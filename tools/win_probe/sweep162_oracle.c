/*
 * sweep162_oracle.c - suite "q1440net": select with negative times, names in short buffers, buffer arrays of the send and receive calls,
 * a socket closed under a waiting call, fragment options, refused connects, wire bytes of WinHTTP headers, RegGetValue sizes.
 * Frame and output: see q1440.h.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include "q1440.h"
#include <afunix.h>
#include <winhttp.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

static void net(void) { WSADATA w; WSAStartup(0x202, &w); }
static SOCKET lo(int type, u_short *port, int bind_it, int fam)
{
    SOCKET s = socket(fam, type, 0); struct sockaddr_storage a; int n = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6); memset(&a, 0, sizeof a);
    if (!bind_it) return s;
    a.ss_family = (short)fam; if (fam == AF_INET) ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK); else ((struct sockaddr_in6 *)&a)->sin6_addr.s6_addr[15] = 1;
    bind(s, (struct sockaddr *)&a, n); getsockname(s, (struct sockaddr *)&a, &n); if (port) *port = ((struct sockaddr_in *)&a)->sin_port; return s;
}
static struct sockaddr_in to(u_short port) { struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = port; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); return a; }
static void pair_(SOCKET *a, SOCKET *b) { u_short p; SOCKET l = lo(SOCK_STREAM, &p, 1, AF_INET); struct sockaddr_in t = to(p); listen(l, 1); *a = socket(AF_INET, SOCK_STREAM, 0); connect(*a, (struct sockaddr *)&t, sizeof t); *b = accept(l, NULL, NULL); closesocket(l); }

/* ---- select ---- */
static struct { struct timeval tv; fd_set r; int use, n, err; DWORD ms; } S;
static DWORD WINAPI sel_thread(void *p)
{
    LARGE_INTEGER a, b, f; (void)p; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a); WSASetLastError(0);
    S.n = select(0, S.use ? &S.r : NULL, NULL, NULL, &S.tv); S.err = WSAGetLastError(); QueryPerformanceCounter(&b); S.ms = (DWORD)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart); return 0;
}
static void grp_select(int arg)
{
    static const long tv[][2] = { { 0, 0 }, { 0, -1 }, { 1, -1 }, { -1, -1 }, { -1, 0 }, { LONG_MIN, 0 }, { -5, 500000 }, { -1, 2000000 }, { -1, 1500000 }, { -1, 1000000 }, { 0, LONG_MIN }, { LONG_MIN, LONG_MIN }, { 0, 999999 }, { 0, 1000000 }, { 0, 1500000 }, { 1, 1000000 }, { LONG_MAX, 0 }, { LONG_MAX, LONG_MAX }, { 0, LONG_MAX }, { 1, -500000 }, { 2, -1000000 }, { 2, -1500000 } };
    static const char *const sn[] = { "no_sets", "idle_socket", "ready_socket" }; int i, k; SOCKET a, b, c, d; (void)arg; net(); pair_(&a, &b); pair_(&c, &d); send(d, "x", 1, 0); Sleep(20);
    for (k = 0; k < 3; k++) for (i = 0; i < (int)(sizeof tv / sizeof *tv); i++) {
        HANDLE t; char e[40]; if (!CASE("%s.{%ld,%ld}", sn[k], tv[i][0], tv[i][1])) continue;
        S.tv.tv_sec = tv[i][0]; S.tv.tv_usec = tv[i][1]; FD_ZERO(&S.r); if (k) FD_SET(k == 1 ? a : c, &S.r); S.use = k > 0; t = CreateThread(NULL, 0, sel_thread, NULL, 0, NULL);
        if (WaitForSingleObject(t, 2300)) { g_ret = -99; g_err = SEED; ROW("still waiting after 2.3 s"); NEXT_PROCESS(); }
        CloseHandle(t); g_ret = S.n; g_err = (DWORD)S.err; if (S.ms < 40) strcpy(e, "at once"); else sprintf(e, "after about %lu ms", (S.ms + 50) / 100 * 100); ROW("%s; set_count=%u", e, S.use ? S.r.fd_count : 0);
    }
}

/* ---- names ---- */
static int ni(int w, void *h, DWORD hl, void *s, DWORD sl, int fl) { struct sockaddr_in a = to(htons(80)); return w ? GetNameInfoW((SOCKADDR *)&a, sizeof a, (PWCHAR)h, hl, (PWCHAR)s, sl, fl) : getnameinfo((SOCKADDR *)&a, sizeof a, (char *)h, hl, (char *)s, sl, fl); }
static const char *seen(int w, BYTE *b, char *o) { b[60] = b[61] = 0; if (b[0] == 0x78 && b[1] == 0x78) return "untouched"; if (w) sprintf(o, "[%.20ls]", (WCHAR *)b); else sprintf(o, "[%.20s]", (char *)b); { char *x = strchr(o, 'x'); if (x) strcpy(x, "...no end]"); } return o; }
static void grp_names(int arg)
{
    static const DWORD hl[] = { 0, 1, 2, 3, 5, 9, 10, 11, 100 }; int i, w; BYTE h[260], s[260]; char o[60], q[60]; (void)arg; net();
    for (w = 0; w < 2; w++) {
        const char *f = w ? "GetNameInfoW" : "getnameinfo";
        for (i = 0; i < 9; i++) {
            if (CASE("%s.numeric_host.size_%lu", f, hl[i])) { memset(h, 0x78, sizeof h); CALL(ni(w, h, hl[i], NULL, 0, NI_NUMERICHOST)); ROW("host=%s", seen(w, h, o)); }
            if (CASE("%s.numeric_service.size_%lu", f, hl[i])) { memset(s, 0x78, sizeof s); CALL(ni(w, NULL, 0, s, hl[i], NI_NUMERICSERV)); ROW("service=%s", seen(w, s, o)); }
            if (CASE("%s.service_name.size_%lu", f, hl[i])) { memset(s, 0x78, sizeof s); CALL(ni(w, NULL, 0, s, hl[i], 0)); ROW("service=%s", seen(w, s, o)); }
            if (CASE("%s.host_name_required.size_%lu", f, hl[i])) { memset(h, 0x78, sizeof h); CALL(ni(w, h, hl[i], NULL, 0, NI_NAMEREQD)); ROW("touched=%d", h[0] != 0x78 || h[1] != 0x78); }
            if (CASE("%s.host_name_or_number.size_%lu", f, hl[i])) { memset(h, 0x78, sizeof h); CALL(ni(w, h, hl[i], NULL, 0, 0)); ROW("touched=%d", h[0] != 0x78 || h[1] != 0x78); }
            if (CASE("%s.host_ok.service_size_%lu", f, hl[i])) { memset(h, 0x78, sizeof h); memset(s, 0x78, sizeof s); CALL(ni(w, h, 100, s, hl[i], NI_NUMERICHOST | NI_NUMERICSERV)); ROW("host=%s service=%s", seen(w, h, o), seen(w, s, q)); }
        }
        if (CASE("%s.no_buffers", f)) { CALL(ni(w, NULL, 0, NULL, 0, 0)); ROW("-"); }
        if (CASE("%s.host_NULL_size_100", f)) { CALL(ni(w, NULL, 100, NULL, 0, NI_NUMERICHOST)); ROW("-"); }
    }
}

/* ---- buffer arrays ---- */
static LPFN_WSARECVMSG rmsg;
static void grp_arrays(int ov)
{
    static const char *const fn[] = { "WSARecv", "WSARecvFrom", "WSARecvMsg", "WSASend", "WSASendTo", "WSASendMsg" }, *const st[] = { "stream", "stream_unconnected", "udp_bound", "udp_unbound" },
        *const vn[] = { "NULL_array_count_1", "NULL_array_count_0", "array_count_0", "count_wraps", "count_7FFFFFFF", "count_FFFFFFFF", "second_entry_unreadable", "array_unreadable", "NULL_buffer_length_5", "NULL_buffer_length_0" };
    int f, s, v; BYTE *na; guarded(4096, 4096, &na); net();
    for (f = 0; f < 6; f++) for (s = 0; s < 4; s++) for (v = 0; v < 10; v++) {
        static char data[64]; SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET; u_short p = 0, q = 0; struct sockaddr_in t; DWORD n = 0xDEAD, fl = 0, cnt = 1; WSABUF *w; OVERLAPPED o, *po = ov ? &o : NULL; int fromlen = sizeof t; WSAMSG m; u_long nb = 1; GUID g = WSAID_WSARECVMSG; const char *pend = "-";
        if (!CASE("%s.%s.%s", fn[f], st[s], vn[v])) continue;
        if (s == 0) { pair_(&a, &b); send(b, "hello", 5, 0); } else if (s == 1) a = socket(AF_INET, SOCK_STREAM, 0); else { a = lo(SOCK_DGRAM, &p, s == 2, AF_INET); b = lo(SOCK_DGRAM, &q, 1, AF_INET); if (s == 2) { t = to(p); sendto(b, "hello", 5, 0, (struct sockaddr *)&t, sizeof t); } }
        if (!ov) ioctlsocket(a, FIONBIO, &nb);
        t = to(s < 2 ? htons(9) : q); w = (WSABUF *)na - 1; w->buf = data; w->len = 5;
        switch (v) { case 0: w = NULL; break; case 1: w = NULL; cnt = 0; break; case 2: cnt = 0; break; case 3: cnt = (DWORD)((1ull << 32) / sizeof(WSABUF)) + 1; break; case 4: cnt = 0x7FFFFFFF; break; case 5: cnt = 0xFFFFFFFF; break; case 6: cnt = 2; break; case 7: w = (WSABUF *)na; break; case 8: w->buf = NULL; break; case 9: w->buf = NULL; w->len = 0; break; }
        memset(&o, 0, sizeof o); o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); memset(&m, 0, sizeof m); m.name = (SOCKADDR *)&t; m.namelen = sizeof t; m.lpBuffers = w; m.dwBufferCount = cnt;
        if (!rmsg) { SOCKET x = socket(AF_INET, SOCK_DGRAM, 0); DWORD k; WSAIoctl(x, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &rmsg, sizeof rmsg, &k, NULL, NULL); closesocket(x); }
        switch (f) {
        case 0: CALL(WSARecv(a, w, cnt, &n, &fl, po, NULL)); break;
        case 1: CALL(WSARecvFrom(a, w, cnt, &n, &fl, (SOCKADDR *)&t, &fromlen, po, NULL)); break;
        case 2: CALL(rmsg(a, &m, &n, po, NULL)); break;
        case 3: CALL(WSASend(a, w, cnt, &n, 0, po, NULL)); break;
        case 4: CALL(WSASendTo(a, w, cnt, &n, 0, (SOCKADDR *)&t, sizeof t, po, NULL)); break;
        case 5: CALL(WSASendMsg(a, &m, 0, &n, po, NULL)); break;
        }
        if (ov && g_ret && g_err == WSA_IO_PENDING) pend = WaitForSingleObject(o.hEvent, 30) ? "waits" : "ended";
        if (n == 0xDEAD) ROW("bytes=untouched pending=%s", pend); else ROW("bytes=%lu pending=%s", n, pend);
        closesocket(a); if (b != INVALID_SOCKET) closesocket(b);
        if (!strcmp(pend, "waits")) WaitForSingleObject(o.hEvent, 1000);
        CloseHandle(o.hEvent);
    }
}

/* ---- the socket is closed while a call waits on it ---- */
static struct { SOCKET s; int f, r, err; DWORD n; } C;
static const char *const cfn[] = { "recv", "recv_PEEK", "recv_WAITALL", "WSARecv", "ReadFile", "recvfrom", "accept", "select_read", "recvfrom_udp", "recv_unix", "WSARecv_unix", "ReadFile_unix" };
static DWORD WINAPI close_thread(void *p)
{
    char b[16]; WSABUF w; DWORD fl = 0; fd_set r; (void)p; w.buf = b; w.len = 16; C.n = 0xDEAD; SetLastError(0);
    switch (C.f) {
    case 0: case 9: C.r = recv(C.s, b, 16, 0); break; case 1: C.r = recv(C.s, b, 16, MSG_PEEK); break; case 2: C.r = recv(C.s, b, 16, MSG_WAITALL); break; case 3: case 10: C.r = WSARecv(C.s, &w, 1, &C.n, &fl, NULL, NULL); break;
    case 4: case 11: C.r = ReadFile((HANDLE)C.s, b, 16, &C.n, NULL); break;
    case 5: case 8: C.r = recvfrom(C.s, b, 16, 0, NULL, NULL); break; case 6: C.r = accept(C.s, NULL, NULL) != INVALID_SOCKET; break; case 7: FD_ZERO(&r); FD_SET(C.s, &r); C.r = select(0, &r, NULL, NULL, NULL); break;
    }
    C.err = (int)GetLastError(); return 0;
}
static int unix_name(struct sockaddr_un *u, const char *n) { memset(u, 0, sizeof *u); u->sun_family = AF_UNIX; return snprintf(u->sun_path, 100, "%.80ls\\%.10s", g_dir, n); }
static void grp_closed(int arg)
{
    int f; (void)arg; net();
    for (f = 0; f < 12; f++) {
        SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET; HANDLE t; int cl, late; if (!CASE("closesocket_during.%s", cfn[f])) continue;
        if (f == 6) { a = lo(SOCK_STREAM, NULL, 1, AF_INET); listen(a, 1); } else if (f == 8) a = lo(SOCK_DGRAM, NULL, 1, AF_INET);
        else if (f > 8) { SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0); struct sockaddr_un u; char nm[8]; sprintf(nm, "u%d", f); unix_name(&u, nm); bind(l, (SOCKADDR *)&u, sizeof u); listen(l, 1); a = socket(AF_UNIX, SOCK_STREAM, 0); if (connect(a, (SOCKADDR *)&u, sizeof u)) { SKIPROW("no_AF_UNIX"); continue; } b = accept(l, NULL, NULL); closesocket(l); }
        else pair_(&a, &b);
        C.s = a; C.f = f; t = CreateThread(NULL, 0, close_thread, NULL, 0, NULL); Sleep(80); cl = closesocket(a); late = WaitForSingleObject(t, 1500) != 0;
        g_ret = late ? -99 : C.r; g_exc = 0; g_err = late ? SEED : (DWORD)C.err; ROW("%s closesocket=%d", late ? "still waiting after 1.5 s" : "ended", cl); if (b != INVALID_SOCKET) closesocket(b);
        if (late) NEXT_PROCESS();
    }
}

/* ---- options ---- */
static void getopt_(SOCKET s, int lv, int o, char *out) { int v = -1, n = sizeof v; if (getsockopt(s, lv, o, (char *)&v, &n)) sprintf(out, "err%d", WSAGetLastError()); else sprintf(out, "%d", v); }
static void setopt_(SOCKET s, int lv, int o, int v, char *out) { if (setsockopt(s, lv, o, (char *)&v, sizeof v)) sprintf(out, "err%d", WSAGetLastError()); else strcpy(out, "ok"); }
static void grp_opts(int arg)
{
    static const struct { const char *n; int o[3], v[3], c; } q[] = { { "fresh", { 0 }, { 0 }, 0 }, { "DF1", { 14 }, { 1 }, 1 }, { "DF0", { 14 }, { 0 }, 1 }, { "DF1_DF0", { 14, 14 }, { 1, 0 }, 2 }, { "MD0", { 71 }, { 0 }, 1 }, { "MD1", { 71 }, { 1 }, 1 }, { "MD2", { 71 }, { 2 }, 1 }, { "MD3", { 71 }, { 3 }, 1 }, { "MD4", { 71 }, { 4 }, 1 }, { "MD-1", { 71 }, { -1 }, 1 },
        { "DF1_MD0", { 14, 71 }, { 1, 0 }, 2 }, { "DF1_MD1", { 14, 71 }, { 1, 1 }, 2 }, { "DF1_MD2", { 14, 71 }, { 1, 2 }, 2 }, { "DF1_MD3", { 14, 71 }, { 1, 3 }, 2 }, { "DF0_MD1", { 14, 71 }, { 0, 1 }, 2 }, { "DF0_MD2", { 14, 71 }, { 0, 2 }, 2 }, { "DF0_MD3", { 14, 71 }, { 0, 3 }, 2 }, { "MD1_DF0", { 71, 14 }, { 1, 0 }, 2 }, { "MD1_DF1", { 71, 14 }, { 1, 1 }, 2 }, { "MD2_DF1", { 71, 14 }, { 2, 1 }, 2 }, { "MD3_DF0", { 71, 14 }, { 3, 0 }, 2 }, { "DF1_DF0_MD1", { 14, 14, 71 }, { 1, 0, 1 }, 3 }, { "MD1_MD0_DF1", { 71, 71, 14 }, { 1, 0, 1 }, 3 } };
    static const int tl[] = { -1, 0, 1, 255, 256, -2 }; int fam, t, i; (void)arg; net();
    for (fam = 0; fam < 2; fam++) for (t = 0; t < 3; t++) {
        int lv = fam ? IPPROTO_IPV6 : IPPROTO_IP; const char *n = fam ? "ipv6" : "ipv4", *tn = t == 2 ? "raw" : t ? "udp" : "tcp";
#define FRESHSOCK() socket(fam ? AF_INET6 : AF_INET, t == 2 ? SOCK_RAW : t ? SOCK_DGRAM : SOCK_STREAM, t == 2 ? (fam ? IPPROTO_ICMPV6 : IPPROTO_ICMP) : 0)
        for (i = 0; i < (int)(sizeof q / sizeof *q) && t < 2; i++) {
            char r[3][20] = { "-", "-", "-" }, d[20], m[20]; int k; SOCKET s; if (!CASE("fragment.%s.%s.%s", n, tn, q[i].n)) continue;
            s = FRESHSOCK(); for (k = 0; k < q[i].c; k++) setopt_(s, lv, q[i].o[k], q[i].v[k], r[k]);
            getopt_(s, lv, 14, d); getopt_(s, lv, 71, m); CALL(0); g_err = SEED; ROW("set=%s,%s,%s then DONTFRAGMENT=%s MTU_DISCOVER=%s", r[0], r[1], r[2], d, m); closesocket(s);
        }
        if (CASE("defaults.%s.%s", n, tn)) { char a[20], b[20], c[20]; SOCKET s = FRESHSOCK(); getopt_(s, SOL_SOCKET, SO_RCVBUF, a); getopt_(s, SOL_SOCKET, SO_SNDBUF, b); getopt_(s, lv, 4, c); CALL(0); g_err = SEED; ROW("SO_RCVBUF=%s SO_SNDBUF=%s TTL=%s", a, b, c); closesocket(s); }
        for (i = 0; i < 6; i++) { char a[20], b[20]; SOCKET s; if (!CASE("ttl.%s.%s.%d", n, tn, tl[i])) continue; s = FRESHSOCK(); if (s == INVALID_SOCKET) { SKIPROW("no_socket"); continue; } setopt_(s, lv, 4, tl[i], a); getopt_(s, lv, 4, b); CALL(0); g_err = SEED; ROW("set=%s then=%s", a, b); closesocket(s); }
    }
}

/* ---- connects ---- */
static DWORD WINAPI accept1(void *p) { SOCKET s = accept(*(SOCKET *)p, NULL, NULL); Sleep(200); closesocket(s); return 0; }
static void grp_connect(int arg)
{
    static const long tv[][2] = { { 0, 0 }, { 0, -1 }, { -1, 0 }, { -1, -1 }, { LONG_MIN, 0 }, { 5, 0 }, { 0, 2000000 }, { 5, -1 } }; int i; u_short p; SOCKET x, s, y; struct sockaddr_in t; struct sockaddr_un u; char a[20], b[20]; (void)arg; net();
    x = lo(SOCK_STREAM, &p, 1, AF_INET); t = to(p);       /* bound, not listening: refused */
    if (CASE("refused.blocking")) { s = socket(AF_INET, SOCK_STREAM, 0); CALL(connect(s, (SOCKADDR *)&t, sizeof t)); getopt_(s, SOL_SOCKET, SO_ERROR, a); getopt_(s, SOL_SOCKET, SO_ERROR, b); ROW("SO_ERROR=%s again=%s", a, b); closesocket(s); }
    if (CASE("refused.blocking.second_connect")) { s = socket(AF_INET, SOCK_STREAM, 0); connect(s, (SOCKADDR *)&t, sizeof t); CALL(connect(s, (SOCKADDR *)&t, sizeof t)); getopt_(s, SOL_SOCKET, SO_ERROR, a); ROW("SO_ERROR=%s", a); closesocket(s); }
    if (CASE("refused.nonblocking")) { u_long nb = 1; fd_set e, w; struct timeval v = { 4, 0 }; int r; s = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(s, FIONBIO, &nb); CALL(connect(s, (SOCKADDR *)&t, sizeof t)); FD_ZERO(&e); FD_SET(s, &e); w = e; r = select(0, NULL, &w, &e, &v); getopt_(s, SOL_SOCKET, SO_ERROR, a); getopt_(s, SOL_SOCKET, SO_ERROR, b); ROW("select=%d write=%d except=%d SO_ERROR=%s again=%s", r, FD_ISSET(s, &w) != 0, FD_ISSET(s, &e) != 0, a, b); closesocket(s); }
    if (CASE("refused.unix_missing_path")) { unix_name(&u, "none"); s = socket(AF_UNIX, SOCK_STREAM, 0); CALL(connect(s, (SOCKADDR *)&u, sizeof u)); getopt_(s, SOL_SOCKET, SO_ERROR, a); ROW("SO_ERROR=%s", a); closesocket(s); }
    if (CASE("refused.unix_nobody_listens")) { y = socket(AF_UNIX, SOCK_STREAM, 0); unix_name(&u, "bound"); bind(y, (SOCKADDR *)&u, sizeof u); s = socket(AF_UNIX, SOCK_STREAM, 0); CALL(connect(s, (SOCKADDR *)&u, sizeof u)); getopt_(s, SOL_SOCKET, SO_ERROR, a); ROW("SO_ERROR=%s", a); closesocket(s); closesocket(y); }
    closesocket(x);
    for (i = 0; i < 8; i++) {
        SOCKET l; HANDLE h; WCHAR ps[12]; struct timeval v; DWORD t0, el; v.tv_sec = tv[i][0]; v.tv_usec = tv[i][1]; if (!CASE("WSAConnectByNameW.{%ld,%ld}", tv[i][0], tv[i][1])) continue;
        l = lo(SOCK_STREAM, &p, 1, AF_INET); listen(l, 4); h = CreateThread(NULL, 0, accept1, &l, 0, NULL); _snwprintf(ps, 12, L"%u", ntohs(p)); s = socket(AF_INET, SOCK_STREAM, 0); t0 = GetTickCount(); CALL(WSAConnectByNameW(s, (WCHAR *)L"localhost", ps, NULL, NULL, NULL, NULL, &v, NULL)); el = GetTickCount() - t0; ROW("%s", el < 1000 ? "at once" : el < 4000 ? "seconds" : "longer"); closesocket(s); closesocket(l); WaitForSingleObject(h, 1000);
    }
    for (i = 0; i < 8; i++) { ADDRINFOEXW *r = NULL; struct timeval v; v.tv_sec = tv[i][0]; v.tv_usec = tv[i][1]; if (!CASE("GetAddrInfoExW.localhost.{%ld,%ld}", tv[i][0], tv[i][1])) continue; CALL(GetAddrInfoExW(L"localhost", NULL, NS_ALL, NULL, NULL, &r, &v, NULL, NULL, NULL)); ROW("result=%d", r != NULL); if (r) FreeAddrInfoExW(r); }
}

/* ---- the wire ---- */
static struct { SOCKET l; char req[4000]; int n; const char *answer, *late; } W;
static DWORD WINAPI server(void *p)
{
    SOCKET s; (void)p; W.n = 0; s = accept(W.l, NULL, NULL);
    while (W.n < 3900) { int k = recv(s, W.req + W.n, 3900 - W.n, 0); if (k <= 0) break; W.n += k; W.req[W.n] = 0; if (strstr(W.req, "\r\n\r\n")) break; }
    send(s, W.answer, (int)strlen(W.answer), 0); if (W.late) { Sleep(400); send(s, W.late, (int)strlen(W.late), 0); }
    shutdown(s, SD_SEND); { char b[100]; DWORD ms = 1000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms); while (recv(s, b, 100, 0) > 0) ; }
    closesocket(s); return 0;
}
static HANDLE serve(u_short *p, const char *answer, const char *late) { W.l = lo(SOCK_STREAM, p, 1, AF_INET); listen(W.l, 4); W.answer = answer; W.late = late; W.req[0] = 0; return CreateThread(NULL, 0, server, NULL, 0, NULL); }
/* CR, LF, TAB visible, the port left out */
static const char *shown(u_short port)
{
    static char o[4000]; char pt[10]; int i, m = 0; char *q; sprintf(pt, ":%u", ntohs(port)); while ((q = strstr(W.req, pt)) != NULL) memmove(q, q + strlen(pt), strlen(q + strlen(pt)) + 1);
    for (i = 0; W.req[i] && m < 3900; i++) { char c = W.req[i]; if (c == '\r') { o[m++] = '\\'; o[m++] = 'r'; } else if (c == '\n') { o[m++] = '\\'; o[m++] = 'n'; } else if (c == '\t') { o[m++] = '\\'; o[m++] = 't'; } else o[m++] = c; } o[m] = 0; return o;
}
static const char OKAY[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
#define F(r, n, a) static PF(r, (WINAPI *n)) a
F(HINTERNET, h_open, (LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD)); F(HINTERNET, h_conn, (HINTERNET, LPCWSTR, INTERNET_PORT, DWORD)); F(HINTERNET, h_req, (HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD)); F(BOOL, h_add, (HINTERNET, LPCWSTR, DWORD, DWORD));
F(BOOL, h_send, (HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR)); F(BOOL, h_recv, (HINTERNET, LPVOID)); F(BOOL, h_read, (HINTERNET, LPVOID, DWORD, LPDWORD)); F(BOOL, h_close, (HINTERNET)); F(BOOL, h_qopt, (HINTERNET, DWORD, LPVOID, LPDWORD)); F(BOOL, h_sopt, (HINTERNET, DWORD, LPVOID, DWORD)); F(BOOL, h_url, (URL_COMPONENTS *, DWORD, LPWSTR, LPDWORD));
static void grp_wire(int arg)
{
    static const struct { const char *n; const WCHAR *h; } hd[] = { { "none", NULL }, { "plain", L"X-A: b" }, { "one_blank", L"X-A: b " }, { "three_blanks", L"X-A: b   " }, { "tab", L"X-A: b\t" }, { "blank_CRLF", L"X-A: b \r\n" }, { "CRLF", L"X-A: b\r\n" }, { "LF", L"X-A: b\n" }, { "blank_between_two", L"X-A: b \r\nX-B: c " }, { "leading_blanks", L"X-A:   b" }, { "no_blank_after_colon", L"X-A:b" }, { "blank_before_colon", L"X-A : b" }, { "leading_blank_of_name", L" X-A: b" }, { "empty_value", L"X-A:" }, { "blank_value", L"X-A: " }, { "no_colon", L"X-A" }, { "folded", L"X-A: b\r\n c" }, { "Host", L"Host: other " }, { "User_Agent", L"User-Agent: q \r\nAccept: z " } };
    static const struct { const char *n; const WCHAR *verb, *obj, *ref; } rq[] = { { "verb_CRLF", L"GET\r\nX-I: 1", L"/p", NULL }, { "verb_blank", L"GET X", L"/p", NULL }, { "verb_trailing_CRLF", L"GET\r\n", L"/p", NULL }, { "referrer_CRLF", NULL, L"/p", L"http://a/\r\nX-I: 1" }, { "referrer_LF", NULL, L"/p", L"http://a/\nX-I: 1" }, { "referrer_plain", NULL, L"/p", L"http://a/" }, { "object_CRLF", NULL, L"/p\r\nX-I: 1", NULL }, { "object_blank", NULL, L"/p q", NULL }, { "verb_lower", L"get", L"/p", NULL } };
    static const DWORD op[] = { WINHTTP_OPTION_USERNAME, WINHTTP_OPTION_PASSWORD, WINHTTP_OPTION_PROXY_USERNAME, WINHTTP_OPTION_PROXY_PASSWORD }; static const char *const on[] = { "USERNAME", "PASSWORD", "PROXY_USERNAME", "PROXY_PASSWORD" }; static const INTERNET_PORT po[] = { 0, 21, 80, 443, 8021 };
    HMODULE m = LoadLibraryW(L"winhttp.dll"); int i, k; HINTERNET hs; (void)arg; net();
    h_open = GET(m, "WinHttpOpen"); h_conn = GET(m, "WinHttpConnect"); h_req = GET(m, "WinHttpOpenRequest"); h_add = GET(m, "WinHttpAddRequestHeaders"); h_send = GET(m, "WinHttpSendRequest"); h_recv = GET(m, "WinHttpReceiveResponse"); h_read = GET(m, "WinHttpReadData"); h_close = GET(m, "WinHttpCloseHandle"); h_qopt = GET(m, "WinHttpQueryOption"); h_sopt = GET(m, "WinHttpSetOption"); h_url = GET(m, "WinHttpCreateUrl");
    hs = h_open(L"agent", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    for (i = 0; i < 28; i++) {
        u_short p; HANDLE t; HINTERNET hc, hr = NULL; BOOL s = FALSE, v = FALSE; DWORD e1 = 0, e2 = 0, e; LONGLONG r; k = i - 19;
        if (i < 19 ? !CASE("AddRequestHeaders.%s", hd[i].n) : !CASE("OpenRequest.%s", rq[k].n)) continue;
        t = serve(&p, OKAY, NULL); hc = h_conn(hs, L"127.0.0.1", ntohs(p), 0); CALL((hr = i < 19 ? h_req(hc, NULL, L"/p", NULL, NULL, NULL, 0) : h_req(hc, rq[k].verb, rq[k].obj, NULL, rq[k].ref, NULL, 0)) != NULL);
        if (hd[i < 19 ? i : 0].h && hr) CALL(h_add(hr, hd[i].h, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE));
        r = g_ret; e = g_err;
        if (hr) { s = h_send(hr, NULL, 0, NULL, 0, 0, 0); e1 = s ? 0 : GetLastError(); if (s) { v = h_recv(hr, NULL); e2 = v ? 0 : GetLastError(); } h_close(hr); }
        if (!s) closesocket(W.l);
        if (WaitForSingleObject(t, 3000)) TerminateThread(t, 0);
        g_ret = r; g_err = e; ROW("(%s) send=%d/%lu receive=%d/%lu wire=[%s]", i < 19 ? "AddRequestHeaders" : "OpenRequest", s, e1, v, e2, shown(p)); h_close(hc); if (s) closesocket(W.l);
    }
    if (CASE("SendRequest.header_with_blank")) { u_short p; HANDLE t = serve(&p, OKAY, NULL); HINTERNET hc = h_conn(hs, L"127.0.0.1", ntohs(p), 0), hr = h_req(hc, L"POST", L"/p", NULL, NULL, NULL, 0); CALL(h_send(hr, L"X-A: b \r\nX-B: c ", (DWORD)-1, (void *)"xy", 2, 2, 0)); QUIET(h_recv(hr, NULL)); h_close(hr); WaitForSingleObject(t, 3000); ROW("wire=[%s]", shown(p)); h_close(hc); closesocket(W.l); }
    for (i = 0; i < 3; i++) if (CASE("ReadData.late_chunk.read_%d", i == 0 ? 3 : i == 1 ? 5 : 100)) {
        u_short p; char b[200]; DWORD n = 0, n2 = 0, t0, el; HANDLE t = serve(&p, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", "6\r\n world\r\n0\r\n\r\n"); HINTERNET hc = h_conn(hs, L"127.0.0.1", ntohs(p), 0), hr = h_req(hc, NULL, L"/p", NULL, NULL, NULL, 0); h_send(hr, NULL, 0, NULL, 0, 0, 0); h_recv(hr, NULL); t0 = GetTickCount(); CALL(h_read(hr, b, i == 0 ? 3 : i == 1 ? 5 : 100, &n)); el = GetTickCount() - t0; QUIET(h_read(hr, b, 100, &n2)); ROW("bytes=%lu %s; next read bytes=%lu", n, el > 200 ? "waited for the second chunk" : "at once", n2); h_close(hr); h_close(hc); WaitForSingleObject(t, 3000); closesocket(W.l); }
    for (i = 0; i < 4; i++) { WCHAR b[40]; DWORD n = sizeof b; HINTERNET hc = h_conn(hs, L"127.0.0.1", 9, 0), hr = h_req(hc, NULL, L"/p", NULL, NULL, NULL, 0);
        memset(b, 0, sizeof b); if (CASE("option.%s.never_set", on[i])) { CALL(h_qopt(hr, op[i], b, &n)); ROW("size=%lu text=[%ls]", n, b); }
        k = h_sopt(hr, op[i], (void *)L"secret", 6); memset(b, 0, sizeof b); n = sizeof b; if (CASE("option.%s.set_and_read", on[i])) { CALL(h_qopt(hr, op[i], b, &n)); ROW("set=%d size=%lu text=[%ls]", k, n, b); }
        n = 0; if (CASE("option.%s.set_and_ask_the_size", on[i])) { CALL(h_qopt(hr, op[i], NULL, &n)); ROW("set=%d size=%lu", k, n); } h_close(hr); h_close(hc); }
    for (i = 0; i < 4; i++) for (k = 0; k < 5; k++) { WCHAR b[200]; DWORD n = 200; URL_COMPONENTS u; if (!CASE("CreateUrl.nScheme_%d.port_%u", i, po[k])) continue; memset(&u, 0, sizeof u); u.dwStructSize = sizeof u; u.nScheme = (INTERNET_SCHEME)i; u.lpszHostName = (WCHAR *)L"h"; u.dwHostNameLength = 1; u.nPort = po[k]; u.lpszUrlPath = (WCHAR *)L"/p"; u.dwUrlPathLength = 2; b[0] = 0; CALL(h_url(&u, 0, b, &n)); ROW("[%ls] length=%lu", b, n); }
}
/* wininet.h cannot be included beside winhttp.h */
static void grp_errdlg(int arg)
{
    HMODULE m = LoadLibraryW(L"wininet.dll"); PF(HANDLE, (WINAPI *op))(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD) = GET(m, "InternetOpenA"); PF(HANDLE, (WINAPI *co))(HANDLE, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR) = GET(m, "InternetConnectA"); PF(HANDLE, (WINAPI *rq))(HANDLE, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR) = GET(m, "HttpOpenRequestA");
    PF(BOOL, (WINAPI *se))(HANDLE, LPCSTR, DWORD, void *, DWORD) = GET(m, "HttpSendRequestA"); PF(DWORD, (WINAPI *ed))(HWND, HANDLE, DWORD, DWORD, void **) = GET(m, "InternetErrorDlg"); PF(BOOL, (WINAPI *cl))(HANDLE) = GET(m, "InternetCloseHandle");
    static const int code[] = { 200, 401, 407 }; static const DWORD er[] = { 0, 12014, 12032 }, fl[] = { 0x08, 0x09, 0x0C }; int i, k, j; (void)arg; net();       /* 8 NO_UI, 1 FILTER_FOR_ERRORS, 4 GENERATE_DATA */
    for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) for (j = 0; j < 3; j++) {
        static char an[300]; u_short p; HANDLE t, s, c, r; BOOL ok; DWORD e; if (!CASE("status_%d.error_%lu.flags_%lx", code[i], er[k], fl[j])) continue;
        sprintf(an, "HTTP/1.1 %d X\r\n%s%s: Basic realm=\"q\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code[i], i ? "" : "X-", code[i] == 407 ? "Proxy-Authenticate" : "WWW-Authenticate"); t = serve(&p, an, NULL);
        s = op("a", 1, NULL, NULL, 0); c = co(s, "127.0.0.1", ntohs(p), NULL, NULL, 3, 0, 0); r = rq(c, "GET", "/p", NULL, NULL, NULL, 0x84000200u /* RELOAD, NO_CACHE_WRITE, NO_UI */, 0); ok = se(r, NULL, 0, NULL, 0); e = ok ? 0 : GetLastError();
        CALL(ed(NULL, r, er[k], fl[j], NULL)); ROW("(return value) HttpSendRequest=%d/%lu", ok, e); cl(r); cl(c); cl(s); closesocket(W.l); WaitForSingleObject(t, 1500);
    }
}

/* ---- RegGetValue ---- */
static void grp_reg(int arg)
{
    static const struct { const WCHAR *n; DWORD t; const WCHAR *d; DWORD c; } vl[] = { { L"shrinks", REG_EXPAND_SZ, L"%Q1440LONGNAME%", 32 }, { L"grows", REG_EXPAND_SZ, L"%Q%", 8 }, { L"multi", REG_MULTI_SZ, L"ab\0cde\0", 16 }, { L"multi_one_end", REG_MULTI_SZ, L"ab\0cde", 14 }, { L"multi_no_end", REG_MULTI_SZ, L"ab\0cde", 12 }, { L"multi_empty", REG_MULTI_SZ, L"", 2 }, { L"sz", REG_SZ, L"abc", 8 }, { L"sz_no_end", REG_SZ, L"abc", 6 }, { L"sz_umlaut", REG_SZ, L"a\xE4\x20AC", 8 } };
    static const DWORD sz[] = { 0, 2, 4, 5, 6, 7, 8, 9, 10, 14, 16, 18, 28, 30, 31, 32, 33, 34, 64, 100 }; HKEY k; int i, w, v; char o[400]; (void)arg;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440net", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL); SetEnvironmentVariableW(L"Q1440LONGNAME", L"ab"); SetEnvironmentVariableW(L"Q", L"a value that is much longer than the name");
    for (v = 0; v < 9; v++) RegSetValueExW(k, vl[v].n, 0, vl[v].t, (const BYTE *)vl[v].d, vl[v].c);
    for (w = 0; w < 2; w++) for (v = 0; v < 9; v++) for (i = -1; i < 20; i++) {
        BYTE b[200]; DWORD n, ty = 99, j; int m = 0; char an[40]; if (i < 0 ? !CASE("RegGetValue%c.%ls.no_buffer", w ? 'W' : 'A', vl[v].n) : !CASE("RegGetValue%c.%ls.size_%lu", w ? 'W' : 'A', vl[v].n, sz[i])) continue;
        snprintf(an, 40, "%ls", vl[v].n); memset(b, 0x5A, sizeof b); n = i < 0 ? 0 : sz[i]; if (w) CALL(RegGetValueW(k, NULL, vl[v].n, RRF_RT_ANY, &ty, i < 0 ? NULL : b, &n)); else CALL(RegGetValueA(k, NULL, an, RRF_RT_ANY, &ty, i < 0 ? NULL : b, &n));
        for (j = 0; j < 40; j++) m += sprintf(o + m, "%02x", b[j]);
        while (m > 1 && o[m - 1] == 'a' && o[m - 2] == '5') m -= 2;
        o[m] = 0; g_err = SEED; ROW("type=%lu size=%lu written=[%s]", ty, n, m ? o : "nothing");
    }
    RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440net");
}
static const Group groups[] = {
    { "select", grp_select, 0, 0, 60000 }, { "names", grp_names, 0, 0, 20000 }, { "arrays", grp_arrays, 0, 0, 15000 }, { "arrays_overlapped", grp_arrays, 1, 0, 20000 }, { "closed", grp_closed, 0, 0, 20000 }, { "options", grp_opts, 0, 0, 8000 },
    { "connect", grp_connect, 0, 0, 30000 }, { "winhttp", grp_wire, 0, 0, 25000 }, { "reg", grp_reg, 0, 0, 8000 }, { "InternetErrorDlg", grp_errdlg, 0, 0, 20000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440net"); }
