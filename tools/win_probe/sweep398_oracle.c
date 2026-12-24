/*
 * sweep398_oracle.c - suite "q1440rt1": how long a connect to an address that never answers (192.0.2.1, reserved for documentation) takes with each TCP_MAXRT (SKR-6). All at once, watched for 78 s.
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { int set, back, r, e, nb; volatile LONG done; double ms; } Co; static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return 1000.0 * (double)c.QuadPart / (double)f.QuadPart; }
static DWORD WINAPI con(void *p) { Co *c = p; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; int n = sizeof c->back; double t; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(9); a.sin_addr.s_addr = htonl(0xC0000201); if (c->set != 7777) setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&c->set, sizeof c->set); getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&c->back, &n); if (c->nb) { u_long o = 1; ioctlsocket(s, FIONBIO, &o); } t = now(); WSASetLastError(0); c->r = connect(s, (void *)&a, sizeof a); c->e = WSAGetLastError(); if (c->nb && c->r) { fd_set w, x; struct timeval tv = { 200, 0 }; int z = sizeof c->e; FD_ZERO(&w); FD_ZERO(&x); FD_SET(s, &w); FD_SET(s, &x); select(0, NULL, &w, &x, &tv); getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&c->e, &z); } c->ms = now() - t; c->done = 1; return 0; }
static void grp_rt(int arg)
{
    static const int v[] = { 7777, -1, 0, 1, 2, 4, 10, 20, 21, 22, 30, 45, 60, 100, 7777, -1, 60 }; static Co c[17]; int i; double t; WSADATA d; (void)arg; if (!CASE("connects_at_once")) return; WSAStartup(0x202, &d); o_[0] = 0; for (i = 0; i < 17; i++) { c[i].set = v[i]; c[i].nb = i >= 14; CloseHandle(CreateThread(NULL, 0, con, &c[i], 0, NULL)); } t = now(); while (now() - t < 78000) { int n = 0; for (i = 0; i < 17; i++) n += c[i].done; if (n == 17) break; Sleep(20); }
    for (i = 0; i < 17; i++) { if (c[i].set == 7777) SAY(" | not set%s", c[i].nb ? " (not blocking)" : ""); else SAY(" | %d%s", c[i].set, c[i].nb ? " (not blocking)" : ""); SAY(" (reads %d): ", c[i].back); if (!c[i].done) SAY("longer than 78 s"); else SAY("%d/%d after %.1f s", c[i].r, c[i].e, c[i].ms / 1000); } put_row();
}
static const Group groups[] = { { "maxrt", grp_rt, 0, 0, 82000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, 1, "q1440rt1"); }
