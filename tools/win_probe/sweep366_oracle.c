/*
 * sweep366_oracle.c - suite "q1440sock4": sockets over loopback.
 *   rest     what arrives of 8 MB that were sent when socket and process end at once, reader slow or standing still for a while      udp   datagrams a socket keeps, by SO_RCVBUF and size
 *   notify   how often a level or edge notification of ProcessSocketNotifications comes      select   write and except set after a refused connect, a reset, both shutdowns
 *   host     gethostbyname(NULL) and (""), WSAAsyncGetHostByName, getaddrinfo("")      dead   time until a connect to an address that does not answer fails
 * Frame and output: q1440.h, q20.h. The host group compares with the machine's name, it never prints it.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include "q20.h"
#include "bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ws2_32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define BIG 8388608
#define SA(a) ((struct sockaddr *)(a))
static void start_(void) { WSADATA w; WSAStartup(0x202, &w); }
static SOCKET listener(struct sockaddr_in *a) { SOCKET l = socket(AF_INET, SOCK_STREAM, 0); int n = sizeof *a; memset(a, 0, sizeof *a); a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, SA(a), n); listen(l, 5); getsockname(l, SA(a), &n); return l; }
static void pair(SOCKET s[2]) { struct sockaddr_in a; SOCKET l = listener(&a); s[0] = socket(AF_INET, SOCK_STREAM, 0); connect(s[0], SA(&a), sizeof a); s[1] = accept(l, NULL, NULL); closesocket(l); }
static void nonblock(SOCKET s) { u_long y = 1; ioctlsocket(s, FIONBIO, &y); }
/* ==== rest ==== the sender is this program again: rest_ MODE PORT FILE */
static const char *const rmode[] = { "closesocket.ExitProcess", "closesocket.TerminateProcess", "ExitProcess_alone", "TerminateProcess_alone", "closesocket.lives_on", "linger_0.closesocket.ExitProcess", "linger_5s.closesocket.ExitProcess", "linger_off.closesocket.ExitProcess", "shutdown.closesocket.ExitProcess", "blocking_send.closesocket.ExitProcess", "overlapped_WSASend.closesocket.ExitProcess", "overlapped_WSASend.ExitProcess_alone" };
static int rest_child(int m, int port, const char *file)
{
    struct sockaddr_in a; SOCKET s; char *b = malloc(BIG), t[300]; int i, first, sum = 0, e = 0, r = 9, ce = 0; DWORD n = 0; ULONGLONG t0; HANDLE h; start_(); for (i = 0; i < BIG; i++) b[i] = (char)(i * 7 + (i >> 11)); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((u_short)port);
    s = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); if (connect(s, SA(&a), sizeof a)) return 7;
    if (m < 9) nonblock(s);
    if (m >= 10) { static OVERLAPPED o; WSABUF w; w.len = BIG; w.buf = b; first = WSASend(s, &w, 1, &n, 0, &o, NULL); e = first ? WSAGetLastError() : 0; sum = first ? -1 : (int)n; }
    else { first = send(s, b, BIG, 0); e = first < 0 ? WSAGetLastError() : 0; sum = first; while (first > 0 && sum < BIG && (i = send(s, b + sum, BIG - sum, 0)) > 0) sum += i; }
    if (m == 5 || m == 6 || m == 7) { struct linger l; l.l_onoff = m != 7; l.l_linger = m == 6 ? 5 : 0; setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l); }
    if (m == 8) shutdown(s, SD_SEND);
    t0 = GetTickCount64(); if (m != 2 && m != 3 && m != 11) { r = closesocket(s); ce = r ? WSAGetLastError() : 0; } t0 = GetTickCount64() - t0;
    snprintf(t, sizeof t, "first send=%d/%d taken=%d closesocket=%d/%d %s", first, e, sum, r, ce, t0 > 4500 ? "after more than 4.5 s" : t0 > 200 ? "after more than 0.2 s" : "at once"); h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, t, (DWORD)strlen(t), &n, NULL); CloseHandle(h);
    if (m == 4) Sleep(2500);
    if (m == 1 || m == 3) TerminateProcess(GetCurrentProcess(), 0);
    ExitProcess(0);
}
static void grp_rest(int stop)
{
    int m; start_();
    for (m = 0; m < 12; m++) {
        struct sockaddr_in a; SOCKET l, s; HANDLE p, h; WCHAR c[MAX_PATH], me[MAX_PATH]; static char b[65536]; char f[MAX_PATH], *t; long long sum = 0; int n, bad = 0, e = 0; ULONGLONG t0; DWORD alive;
        if (stop && m != 0 && m != 1 && m != 2 && m != 8) continue;
        if (!CASE("%s.%s", stop ? "reader_stands_still_9s" : "reader_slow", rmode[m])) continue;
        o_[0] = 0; l = listener(&a); path_in(c, L"sender.txt"); DeleteFileW(c); snprintf(f, sizeof f, "%ls", c); GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH, L"rest_ %d %d \"%hs\"", m, ntohs(a.sin_port), f); p = start(me, c, GetStdHandle(STD_ERROR_HANDLE)); if (!p) { SKIPROW("no child"); continue; }
        s = accept(l, NULL, NULL); closesocket(l); Sleep(400); if (stop) { n = recv(s, b, 65536, 0); if (n > 0) sum = n; Sleep(9000); } alive = WaitForSingleObject(p, 0); { int ms = 12000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms); }
        t0 = GetTickCount64(); while ((n = recv(s, b, 65536, 0)) > 0) { int i; for (i = 0; i < n; i += 997) bad += b[i] != (char)((sum + i) * 7 + ((sum + i) >> 11)); sum += n; if ((sum & 0xFFFFF) < n) Sleep(20); if (GetTickCount64() - t0 > 12000) { SAY("GIVEN UP "); break; } }
        e = n < 0 ? WSAGetLastError() : 0; closesocket(s); WaitForSingleObject(p, 7000); TerminateProcess(p, 9); CloseHandle(p);
        h = CreateFileA(f, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL); t = h == INVALID_HANDLE_VALUE ? _strdup("(no text)") : slurp(h);
        SAY("arrived=%s end=%s/%d%s sender %s when reading began; sender: %s", sum == BIG ? "all" : sum > 0 ? "a part" : "nothing", n == 0 ? "clean" : "error", e, bad ? " BYTES WRONG" : "", alive ? "lives" : "is gone", t); if (sum != BIG && sum) SAY(" [%lld KB]", sum >> 10); put_row(); free(t);
    }
}
/* ==== udp ==== */
static void grp_udp(int arg)
{
    static const int bufs[] = { -1, 8192, 65536, 262144, 1048576 }, sz[] = { 0, 1, 100, 1200 }; int i, k; (void)arg; start_();
    for (i = 0; i < 5; i++) for (k = 0; k < 4; k++) if (CASE("rcvbuf_%d.size_%d", bufs[i], sz[k])) {
        struct sockaddr_in a; SOCKET r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0); int n = sizeof a, got = 0, sent = 0, v = 0, room = 0, e = 0, max; static char b[1500]; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(r, SA(&a), n); getsockname(r, SA(&a), &n);
        if (bufs[i] >= 0) setsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&bufs[i], 4); n = 4; getsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&room, &n); max = sz[k] ? room / sz[k] * 3 + 200 : room * 2; if (max > 120000) max = 120000;
        while (sent < max) { if (sendto(s, b, sz[k], 0, SA(&a), sizeof a) < 0) { e = WSAGetLastError(); break; } sent++; } Sleep(50); nonblock(r); while (recv(r, b, sizeof b, 0) >= 0) got++; v = WSAGetLastError();
        o_[0] = 0; SAY("SO_RCVBUF=%d kept=%d of %d, %d bytes; the end %d, sendto %d", room, got, sent, got * sz[k], v, e); put_row(); closesocket(r); closesocket(s); }
}
/* ==== notify ==== */
typedef struct { SOCKET s; void *key; UINT16 filter; UINT8 op, trigger; DWORD result; } Reg;
static DWORD (WINAPI *psn)(HANDLE, UINT32, Reg *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);
static void deq(const char *w, HANDLE p, Reg *r, int max) { OVERLAPPED_ENTRY e[8]; UINT32 n = 0, i; DWORD x; memset(e, 0, sizeof e); x = psn(p, r ? 1 : 0, r, 40, (ULONG)max, max ? e : NULL, &n); SAY(" %s:%lu,%u", w, x, n); if (r) SAY("(reg %lu)", r->result); for (i = 0; i < n && i < 8; i++) SAY("{%lX}", e[i].dwNumberOfBytesTransferred); }
static void grp_notify(int arg)
{
    static const struct { const char *n; UINT8 t; } tr[] = { { "level_persistent", 6 }, { "level_oneshot", 5 }, { "edge_persistent", 10 }, { "edge_oneshot", 9 } }; static const struct { const char *n; UINT16 f; } fi[] = { { "in", 1 }, { "out", 2 }, { "in_out_hangup", 7 } }; int i, k, q; (void)arg; start_(); psn = (void *)GET(GetModuleHandleW(L"ws2_32.dll"), "ProcessSocketNotifications");
    for (i = 0; i < 4; i++) for (k = 0; k < 3; k++) for (q = 1; q <= 8; q += 7) if (CASE("%s.%s.room_%d", tr[i].n, fi[k].n, q)) {
        SOCKET s[2]; HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); Reg r; char b[20]; if (!psn) { SKIPROW("no function"); continue; } pair(s); nonblock(s[0]); memset(&r, 0, sizeof r); r.s = s[0]; r.key = (void *)0x1440; r.filter = fi[k].f; r.op = 1; r.trigger = tr[i].t; o_[0] = 0;
        deq("register", p, &r, 0); deq("empty", p, NULL, q); send(s[1], "0123456789", 10, 0); Sleep(30); deq("10_unread", p, NULL, q); deq("again", p, NULL, q); deq("again", p, NULL, q); recv(s[0], b, 3, 0); deq("7_unread", p, NULL, q); deq("again", p, NULL, q); send(s[1], "abc", 3, 0); Sleep(30); deq("3_more", p, NULL, q); deq("again", p, NULL, q);
        recv(s[0], b, 20, 0); deq("all_read", p, NULL, q); deq("again", p, NULL, q); send(s[1], "x", 1, 0); Sleep(30); deq("1_more", p, NULL, q); deq("again", p, NULL, q); closesocket(s[1]); Sleep(30); deq("peer_closed", p, NULL, q); deq("again", p, NULL, q); closesocket(s[0]); deq("closed", p, NULL, q); deq("again", p, NULL, q); put_row(); CloseHandle(p); }
}
/* ==== select ==== which: 1 read, 2 write, 4 except */
static void sel(const char *n, SOCKET s, int which, int ms)
{
    fd_set f[3]; struct timeval t; int i, r, e; ULONGLONG t0 = GetTickCount64(); t.tv_sec = ms / 1000; t.tv_usec = ms % 1000 * 1000; for (i = 0; i < 3; i++) { FD_ZERO(&f[i]); if (which >> i & 1) FD_SET(s, &f[i]); }
    r = select(0, which & 1 ? &f[0] : NULL, which & 2 ? &f[1] : NULL, which & 4 ? &f[2] : NULL, &t); e = r < 0 ? WSAGetLastError() : 0; t0 = GetTickCount64() - t0; SAY(" %s=%d/%d%s%s%s", n, r, e, which & 1 && FD_ISSET(s, &f[0]) ? " readable" : "", which & 2 && FD_ISSET(s, &f[1]) ? " writable" : "", which & 4 && FD_ISSET(s, &f[2]) ? " except" : ""); if (t0 < 60) SAY(" at once;"); else if (r == 0 && t0 + 60 >= (ULONGLONG)ms && t0 < (ULONGLONG)ms + 200) SAY(" after the whole time;"); else SAY(" after %llu00 ms;", (t0 + 50) / 100);
}
static void grp_select(int arg)
{
    static const char *const how[] = { "reset_by_the_peer", "reset_by_the_peer.then_recv", "both_shut_down", "peer_shut_down", "own_shutdown", "peer_closed", "own_shutdown_both" }; int i, w; (void)arg; start_();
    for (i = 0; i < 7; i++) for (w = 1; w < 8; w++) if (w != 3 && w != 5 && w != 6 && CASE("%s.%s%s%s", how[i], w & 1 ? "read" : "", w & 2 ? "write" : "", w & 4 ? "except" : "")) { SOCKET s[2]; struct linger l = { 1, 0 }; char b[4]; o_[0] = 0; pair(s); nonblock(s[0]);
        if (i < 2) { setsockopt(s[1], SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l); closesocket(s[1]); } if (i == 2 || i == 3) shutdown(s[1], SD_SEND); if (i == 2 || i == 4) shutdown(s[0], SD_SEND); if (i == 5) closesocket(s[1]); if (i == 6) shutdown(s[0], SD_BOTH); Sleep(50); if (i == 1) { int n = recv(s[0], b, 4, 0); int e = n < 0 ? WSAGetLastError() : 0; SAY(" recv=%d/%d", n, e); } sel("select", s[0], w, 400); sel("again", s[0], w, 400); put_row(); closesocket(s[0]); }
    for (w = 1; w < 8; w++) if (CASE("refused_connect.%s%s%s", w & 1 ? "read" : "", w & 2 ? "write" : "", w & 4 ? "except" : "")) { struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0), l = listener(&a); int e = 0, n = 4, c, x; closesocket(l); nonblock(s); c = connect(s, SA(&a), sizeof a); x = c ? WSAGetLastError() : 0; o_[0] = 0; SAY("connect=%d/%d", c, x); sel("select", s, w, 4000); sel("again", s, w, 300); getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &n); SAY(" SO_ERROR=%d", e); getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &n); SAY(" then %d", e); put_row(); closesocket(s); }
    if (CASE("refused_connect.blocking")) { struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0), l = listener(&a); int c; ULONGLONG t0; closesocket(l); t0 = GetTickCount64(); c = connect(s, SA(&a), sizeof a); c = c ? WSAGetLastError() : 0; t0 = GetTickCount64() - t0; o_[0] = 0; SAY("%d after %s", c, t0 < 100 ? "less than 0.1 s" : t0 < 1500 ? "0.1 to 1.5 s" : t0 < 2500 ? "1.5 to 2.5 s" : "more than 2.5 s"); put_row(); closesocket(s); }
}
/* ==== host ==== */
static void hent(const struct hostent *h, int e)
{
    char own[256] = ""; const char *k; int i, j, n = 0, nm = 0, same = 0, loop = 0, type, len; ULONG mine[20]; struct hostent *o; if (!h) { SAY("NULL/%d", e); return; }
    gethostname(own, 255); type = h->h_addrtype; len = h->h_length; k = !h->h_name ? "NULL" : !_stricmp(h->h_name, own) ? "the own name" : !_strnicmp(h->h_name, own, strlen(own)) && h->h_name[strlen(own)] == '.' ? "the own name with a domain" : !strcmp(h->h_name, "localhost") ? "localhost" : !strcmp(h->h_name, "127.0.0.1") ? "127.0.0.1" : "ANOTHER";
    for (i = 0; h->h_addr_list[i] && n < 20; i++) { memcpy(&mine[n], h->h_addr_list[i], 4); loop += (mine[n++] & 0xFF) == 127; }
    o = gethostbyname(own); for (i = 0; o && o->h_addr_list[i]; i++) { nm++; for (j = 0; j < n; j++) same += !memcmp(o->h_addr_list[i], &mine[j], 4); }
    SAY("name=%s type=%d length=%d addresses=%d loopback=%d; gethostbyname(own name) has %d, %d of them here", k, type, len, n, loop, nm, same);
}
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM b) { if (m == WM_USER + 7) { SetPropA(w, "e", (HANDLE)(ULONG_PTR)(HIWORD(b) + 1)); return 0; } return DefWindowProcA(w, m, a, b); }
static void grp_host(int arg)
{
    static const char *const n[] = { "NULL", "empty", "localhost", "127.0.0.1", "blank" }, *const v[] = { NULL, "", "localhost", "127.0.0.1", " " }; int i; (void)arg; start_();
    for (i = 0; i < 5; i++) if (CASE("gethostbyname.%s", n[i])) { struct hostent *h; o_[0] = 0; g_exc = 0; TRY WSASetLastError(77); h = gethostbyname(v[i]); hent(h, h ? 0 : WSAGetLastError()); CATCH if (g_exc) { SAY("EXC %08lX", g_exc); g_exc = 0; } put_row(); }
    for (i = 0; i < 4; i++) if (CASE("WSAAsyncGetHostByName.%s", n[i])) { static char b[MAXGETHOSTSTRUCT]; HWND w = CreateWindowA("STATIC", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL); MSG m; ULONGLONG t0 = GetTickCount64(); HANDLE h = NULL; int le = 0; ULONG_PTR e = 0; o_[0] = 0; SetWindowLongPtrA(w, GWLP_WNDPROC, (LONG_PTR)wp); g_exc = 0; TRY WSASetLastError(77); h = WSAAsyncGetHostByName(w, WM_USER + 7, v[i], b, sizeof b); le = WSAGetLastError(); CATCH if (g_exc) { SAY("EXC %08lX", g_exc); g_exc = 0; } else SAY("handle=%d/%d ", h != NULL, h ? 0 : le); while (h && !e && GetTickCount64() - t0 < 5000) { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); e = (ULONG_PTR)GetPropA(w, "e"); Sleep(5); } if (h) { if (e == 1) hent((struct hostent *)b, 0); else if (e) SAY("message with error %d", (int)e - 1); else SAY("no message"); } put_row(); }
    for (i = 0; i < 6; i++) if (CASE("getaddrinfo.%s", i == 0 ? "empty,port" : i == 1 ? "NULL,port" : i == 2 ? "empty,NULL" : i == 3 ? "NULL,NULL" : i == 4 ? "NULL,port,PASSIVE" : "empty,port,PASSIVE")) { struct addrinfo hi, *r = NULL, *q; int e, c = 0, lo = 0, any = 0; memset(&hi, 0, sizeof hi); hi.ai_family = AF_INET; hi.ai_flags = i > 3 ? AI_PASSIVE : 0; hi.ai_socktype = SOCK_STREAM; e = getaddrinfo(i == 0 || i == 2 || i == 5 ? "" : NULL, i == 2 || i == 3 ? NULL : "80", &hi, &r); for (q = r; q; q = q->ai_next) { ULONG x = ((struct sockaddr_in *)q->ai_addr)->sin_addr.s_addr; c++; lo += (x & 0xFF) == 127; any += !x; } o_[0] = 0; SAY("%d addresses=%d loopback=%d any=%d", e, c, lo, any); put_row(); }
}
/* ==== dead ==== */
typedef struct { int maxrt, res, err; ULONGLONG ms; const char *to; } Dead;
static DWORD WINAPI dth(void *x) { Dead *d = x; struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); ULONGLONG t; if (d->maxrt) setsockopt(s, IPPROTO_TCP, 5 /* TCP_MAXRT */, (char *)&d->maxrt, 4); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = inet_addr(d->to); a.sin_port = htons(9); t = GetTickCount64(); d->res = connect(s, SA(&a), sizeof a); d->err = d->res ? WSAGetLastError() : 0; d->ms = GetTickCount64() - t; closesocket(s); return 0; }
static void grp_dead(int arg)
{
    static Dead d[] = { { 0, 0, 0, 0, "192.0.2.1" }, { 5, 0, 0, 0, "192.0.2.1" }, { 0, 0, 0, 0, "198.51.100.77" }, { 40, 0, 0, 0, "192.0.2.1" }, { 0, 0, 0, 0, "10.255.255.1" } }; HANDLE t[5]; int i, v, n; SOCKET s; (void)arg; start_();
    if (CASE("connect")) { for (i = 0; i < 5; i++) t[i] = CreateThread(NULL, 0, dth, &d[i], 0, NULL); WaitForMultipleObjects(5, t, TRUE, 23500); o_[0] = 0; for (i = 0; i < 5; i++) if (WaitForSingleObject(t[i], 0)) SAY(" {%s TCP_MAXRT %d: still waiting after 23.5 s}", d[i].to, d[i].maxrt); else SAY(" {%s TCP_MAXRT %d: %d/%d after %llu.%llu s}", d[i].to, d[i].maxrt, d[i].res, d[i].err, d[i].ms / 1000, d[i].ms % 1000 / 100); put_row(); }
    s = socket(AF_INET, SOCK_STREAM, 0); if (CASE("options")) { o_[0] = 0; for (i = 5; i < 19; i++) { v = -1; n = 4; if (getsockopt(s, IPPROTO_TCP, i, (char *)&v, &n)) SAY(" %d:error", i); else SAY(" %d:%d", i, v); } put_row(); }
    run_lines("netsh_global", L"C:\\Windows\\System32\\netsh.exe", L" int tcp show global", g_dir, 9000);
}
static const Group groups[] = { { "rest", grp_rest, 0, 0, 40000 }, { "udp", grp_udp, 0, 0, 20000 }, { "notify", grp_notify, 0, 0, 30000 }, { "select", grp_select, 0, 0, 25000 }, { "host", grp_host, 0, 0, 14000 } };
static const Group slow[] = { { "rest", grp_rest, 1, 0, 60000 }, { "dead", grp_dead, 0, 0, 46000 } };
#ifndef Q366_SLOW
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; (void)slow; if (argc == 5 && !strcmp(argv[1], "rest_")) return rest_child(atoi(argv[2]), atoi(argv[3]), argv[4]); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sock4"); }
#else
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; (void)groups; if (argc == 5 && !strcmp(argv[1], "rest_")) return rest_child(atoi(argv[2]), atoi(argv[3]), argv[4]); return frame_main(argc, argv, slow, sizeof slow / sizeof *slow, "q1440sock5"); }
#endif
