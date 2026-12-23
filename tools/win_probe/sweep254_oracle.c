/*
 * sweep254_oracle.c - suite "q1440sock3": question 305, ws2_32.
 *   pending  an overlapped WSARecv waits, then its buffer is made unreadable or freed, then ten bytes arrive: what the call says, whether the
 *            connection lives, who gets the ten bytes and the next ten
 *   bad      recv, WSARecv, recvfrom and send with a bad buffer on a socket that does not block, with and without data
 *   again    ConnectEx, DisconnectEx(TF_REUSE_SOCKET), ConnectEx once more after 0 to 200 ms
 * TCP over 127.0.0.1 and AF_UNIX. Frame and output: see q1440.h.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
typedef struct { ADDRESS_FAMILY f; char path[108]; } Un;
static char o_[2000];
static void SAY(const char *f, ...) { va_list a; size_t n = strlen(o_); va_start(a, f); vsnprintf(o_ + n, sizeof o_ - n, f, a); va_end(a); }
static void up(void) { WSADATA d; static int on; if (!on++) WSAStartup(MAKEWORD(2, 2), &d); }
/* c: the client, overlapped; s: the other end */
static int two(int un, SOCKET *c, SOCKET *s)
{
    SOCKET l; static int k; up(); if (un) { Un a; WCHAR p[MAX_PATH], q[MAX_PATH]; swprintf(q, 40, L"s%lu_%d", GetCurrentProcessId(), ++k); path_in(p, q); memset(&a, 0, sizeof a); a.f = 1; WideCharToMultiByte(CP_UTF8, 0, p, -1, a.path, sizeof a.path, NULL, NULL); l = socket(1, SOCK_STREAM, 0); if (l == INVALID_SOCKET || bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 1)) { SAY("AF_UNIX_listen=%d ", WSAGetLastError()); return 0; } *c = WSASocketW(1, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); if (connect(*c, (struct sockaddr *)&a, sizeof a)) { SAY("AF_UNIX_connect=%d ", WSAGetLastError()); return 0; } }
    else { struct sockaddr_in a; int n = sizeof a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &n); *c = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); if (connect(*c, (struct sockaddr *)&a, sizeof a)) { SAY("connect=%d ", WSAGetLastError()); return 0; } }
    *s = accept(l, NULL, NULL); closesocket(l); return *s != INVALID_SOCKET;
}
static void take(const char *what, SOCKET c) { char b[64]; DWORD ms = 400; int n; u_long z = 0; ioctlsocket(c, FIONBIO, &z); setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4); memset(b, 0, sizeof b); WSASetLastError(0); n = recv(c, b, 40, 0); SAY("| %s=%d/%d%s%s ", what, n, n < 0 ? WSAGetLastError() : 0, n > 0 ? ":" : "", b); }
static const char *const kn[] = { "PAGE_NOACCESS", "PAGE_READONLY", "PAGE_GUARD", "VirtualFree", "decommitted", "untouched" };
static void spoil(BYTE *p, int k) { DWORD old; BOOL r; SetLastError(0); r = k < 3 ? VirtualProtect(p, 4096, k == 0 ? PAGE_NOACCESS : k == 1 ? PAGE_READONLY : PAGE_READWRITE | PAGE_GUARD, &old) : k == 3 ? VirtualFree(p, 0, MEM_RELEASE) : k == 4 ? VirtualFree(p, 4096, MEM_DECOMMIT) : 1; SAY("%s=%d/%lu ", kn[k], r, GetLastError()); }
static void grp_pending(int arg)
{
    int un, k; (void)arg;
    for (un = 0; un < 2; un++) for (k = 0; k < 6; k++) if (CASE("%s.WSARecv.%s", un ? "AF_UNIX" : "TCP", kn[k])) {
        SOCKET c, s; BYTE *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); WSAOVERLAPPED ov; WSABUF b = { 10, (char *)p }; DWORD n = 0x1440, f = 0; int r; o_[0] = 0; if (!two(un, &c, &s)) { ROW("%s", o_); continue; }
        memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); r = WSARecv(c, &b, 1, &n, &f, &ov, NULL); SAY("WSARecv=%d/%d ", r, r ? WSAGetLastError() : 0); spoil(p, k); send(s, "0123456789", 10, 0); r = (int)WaitForSingleObject(ov.hEvent, 600); SAY("| wait=%d ", r); n = 0x1440; WSASetLastError(0); r = WSAGetOverlappedResult(c, &ov, &n, FALSE, &f); SAY("WSAGetOverlappedResult=%d/%d bytes=%lu Internal=%08lX ", r, r ? 0 : WSAGetLastError(), n, (DWORD)ov.Internal);
        take("recv", c); send(s, "abcdefghij", 10, 0); take("recv", c); WSASetLastError(0); r = send(c, "xy", 2, 0); SAY("| send=%d/%d ", r, r < 0 ? WSAGetLastError() : 0); g_ret = 0; g_exc = 0; g_err = SEED; ROW("%s", o_); closesocket(c); closesocket(s); CloseHandle(ov.hEvent);
    }
}
static void grp_bad(int arg)
{
    static const char *const bn[] = { "NULL", "address_1000h", "PAGE_NOACCESS", "PAGE_READONLY", "freed", "last_5_bytes_are_bad" }, *const fn[] = { "recv", "WSARecv", "recv_MSG_PEEK", "WSARecv_overlapped", "recvfrom_UDP", "send" }; int un, f, b, d; (void)arg;
    for (un = 0; un < 2; un++) for (f = 0; f < 6; f++) for (d = 0; d < 2; d++) for (b = 0; b < 6; b++) { if (un && f == 4) continue; if (f == 5 && d) continue; if (!CASE("%s.%s.%s.%s", un ? "AF_UNIX" : "TCP", fn[f], f == 5 ? "does_not_block" : d ? "ten_bytes_wait" : "nothing_waits", bn[b])) continue;
        { SOCKET c, s; BYTE *p = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *q = p; DWORD old, n = 0x1440, fl = 0; u_long one = 1; WSABUF w; WSAOVERLAPPED ov; LONGLONG r; int e = 0; struct sockaddr_in a, me; int al = sizeof a; o_[0] = 0;
        if (f == 4) { up(); memset(&me, 0, sizeof me); me.sin_family = AF_INET; me.sin_addr.s_addr = htonl(INADDR_LOOPBACK); c = socket(AF_INET, SOCK_DGRAM, 0); s = socket(AF_INET, SOCK_DGRAM, 0); bind(c, (struct sockaddr *)&me, sizeof me); getsockname(c, (struct sockaddr *)&me, &al); connect(s, (struct sockaddr *)&me, sizeof me); } else if (!two(un, &c, &s)) { ROW("%s", o_); continue; }
        if (d) { send(s, "0123456789", 10, 0); Sleep(30); } ioctlsocket(c, FIONBIO, &one); if (b == 0) q = NULL; else if (b == 1) q = (BYTE *)0x1000; else if (b == 2) VirtualProtect(p, 4096, PAGE_NOACCESS, &old); else if (b == 3) VirtualProtect(p, 4096, PAGE_READONLY, &old); else if (b == 4) VirtualFree(p, 0, MEM_RELEASE); else { VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old); q = p + 4091; }
        w.len = 10; w.buf = (char *)q; memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); WSASetLastError(0); al = sizeof a;
        CALL(f == 0 ? recv(c, (char *)q, 10, 0) : f == 1 ? WSARecv(c, &w, 1, &n, &fl, NULL, NULL) : f == 2 ? recv(c, (char *)q, 10, MSG_PEEK) : f == 3 ? WSARecv(c, &w, 1, &n, &fl, &ov, NULL) : f == 4 ? recvfrom(c, (char *)q, 10, 0, (struct sockaddr *)&a, &al) : send(c, (char *)q, 10, 0)); r = g_ret; e = (int)g_err; SAY("bytes=%lu ", n); if (f == 3 && (DWORD)e == WSA_IO_PENDING) { send(s, "0123456789", 10, 0); WaitForSingleObject(ov.hEvent, 400); fl = 0; n = 0x1440; WSASetLastError(0); { BOOL ok = WSAGetOverlappedResult(c, &ov, &n, FALSE, &fl); int le = WSAGetLastError(); SAY("pending,then=%d/%d,%lu ", ok, ok ? 0 : le, n); } }
        { DWORD x = g_exc; if (f != 5) { if (!d) { send(s, "ABCDEFGHIJ", 10, 0); Sleep(20); } take("a_good_recv", c); take("again", c); } else { take("the_other_side_gets", s); } g_exc = x; } g_ret = r; g_err = (DWORD)e; ROW("%s", o_); closesocket(c); closesocket(s); } }
}
typedef BOOL (PASCAL *cx_t)(SOCKET, const struct sockaddr *, int, void *, DWORD, DWORD *, OVERLAPPED *); typedef BOOL (PASCAL *dx_t)(SOCKET, OVERLAPPED *, DWORD, DWORD);
static int done(SOCKET s, OVERLAPPED *o, BOOL r, const char *what) { DWORD n = 0, f = 0; int e = r ? 0 : WSAGetLastError(), w; SAY("%s=%d/%d", what, r, e); if (!r && e != ERROR_IO_PENDING) { SAY(" "); return e; } w = (int)WaitForSingleObject(o->hEvent, 3000); WSASetLastError(0); r = WSAGetOverlappedResult(s, o, &n, FALSE, &f); e = r ? 0 : WSAGetLastError(); SAY(w ? ",still_waits " : ",then_%d/%d ", r, e); return w ? -1 : e; }
static void grp_again(int arg)
{
    static const int wait[] = { 0, 20 }; int i, open, other, bound; static const GUID cg = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } }, dg = { 0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 } }; (void)arg;
    for (other = 0; other < 2; other++) for (open = 0; open < 3; open++) for (bound = 0; bound < 2; bound++) for (i = 0; i < 2; i++) if ((other || open == 2) && CASE("%s.%s.%s.after_%d_ms", other ? "another_listener" : "the_same_listener", open == 0 ? "accepted_socket_closed_before" : open == 1 ? "accepted_socket_open" : "accepted_socket_got_the_end_and_is_open", bound ? "bind_again" : "no_bind", wait[i])) {
        SOCKET l[2], c, s, t; struct sockaddr_in a[2], me, m2; int k, n; cx_t cx = NULL; dx_t dx = NULL; DWORD got; OVERLAPPED ov; char b[10]; up(); o_[0] = 0; memset(a, 0, sizeof a); for (k = 0; k < 2; k++) { a[k].sin_family = AF_INET; a[k].sin_addr.s_addr = htonl(INADDR_LOOPBACK); l[k] = socket(AF_INET, SOCK_STREAM, 0); bind(l[k], (struct sockaddr *)&a[k], sizeof *a); listen(l[k], 5); n = sizeof *a; getsockname(l[k], (struct sockaddr *)&a[k], &n); }
        c = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&cg, sizeof cg, &cx, sizeof cx, &got, NULL, NULL); WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&dg, sizeof dg, &dx, sizeof dx, &got, NULL, NULL); memset(&me, 0, sizeof me); me.sin_family = AF_INET; me.sin_addr.s_addr = htonl(INADDR_ANY); bind(c, (struct sockaddr *)&me, sizeof me); memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (done(c, &ov, cx(c, (struct sockaddr *)&a[0], sizeof *a, NULL, 0, NULL, &ov), "ConnectEx")) { ROW("%s", o_); continue; } n = sizeof me; setsockopt(c, SOL_SOCKET, 0x7010 /* SO_UPDATE_CONNECT_CONTEXT */, NULL, 0); getsockname(c, (struct sockaddr *)&me, &n); s = accept(l[0], NULL, NULL); if (!open) { closesocket(s); Sleep(20); } ResetEvent(ov.hEvent); if (!dx) { SKIPROW("no_DisconnectEx"); continue; } done(c, &ov, dx(c, &ov, 2 /* TF_REUSE_SOCKET */, 0), "DisconnectEx"); if (open == 2) { n = recv(s, b, 10, 0); SAY("other_side_recv=%d ", n); } if (wait[i]) { LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0); do QueryPerformanceCounter(&t1); while ((t1.QuadPart - t0.QuadPart) * 1000 < wait[i] * f.QuadPart); }
        if (bound) { memset(&m2, 0, sizeof m2); m2.sin_family = AF_INET; WSASetLastError(0); k = bind(c, (struct sockaddr *)&m2, sizeof m2); SAY("bind=%d/%d ", k, k ? WSAGetLastError() : 0); } ResetEvent(ov.hEvent); WSASetLastError(0); k = done(c, &ov, cx(c, (struct sockaddr *)&a[other], sizeof *a, NULL, 0, NULL, &ov), "| ConnectEx"); n = sizeof m2; if (!k) { setsockopt(c, SOL_SOCKET, 0x7010, NULL, 0); getsockname(c, (struct sockaddr *)&m2, &n); SAY("local_port=%s ", m2.sin_port == me.sin_port ? "same" : "another"); t = accept(l[other], NULL, NULL); send(c, "hello", 5, 0); n = recv(t, b, 10, 0); SAY("the_new_side_gets=%d ", n); closesocket(t); }
        else if (k > 0) { ResetEvent(ov.hEvent); Sleep(100); WSASetLastError(0); done(c, &ov, cx(c, (struct sockaddr *)&a[other], sizeof *a, NULL, 0, NULL, &ov), "once_more_after_100_ms"); }
        g_ret = k; g_exc = 0; g_err = SEED; ROW("%s", o_); if (open) closesocket(s); closesocket(c); closesocket(l[0]); closesocket(l[1]); CloseHandle(ov.hEvent);
    }
}
static const Group groups[] = { { "again", grp_again, 0, 0, 80000 } };      /* (push 23 had pending, bad and the first 23 rows of again) */
int main(int argc, char **argv) { (void)guarded; (void)grp_pending; (void)grp_bad; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sock3"); }
