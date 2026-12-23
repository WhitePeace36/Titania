/*
 * sweep115_oracle.c - what runs 1 and 2 of wave 1440 left open (frame and row format: q1440.h).
 *   order     in which order do the completion routines of several due timers run?
 *   backlog   AF_UNIX and TCP: how many connections does a listener without accept take, and what happens to the next?
 */
#include "q1440.h"
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif

static char g_seq[64];
static VOID CALLBACK seq_apc(void *arg, DWORD lo, DWORD hi) { size_t n = strlen(g_seq); (void)lo; (void)hi; if (n < 60) { g_seq[n] = (char)('0' + (int)(ULONG_PTR)arg); g_seq[n + 1] = 0; } }
static VOID CALLBACK user_apc(ULONG_PTR arg) { seq_apc((void *)arg, 0, 0); }
static void grp_order(int arg)
{
    /* due times in ms of timers 1, 2, 3 in the order of the SetWaitableTimer calls; 0 no timer; user: QueueUserAPC after the wait */
    static const struct { const char *n; int due[3], user; } c[] = { { "5_40_80", { 5, 40, 80 }, 0 }, { "80_40_5", { 80, 40, 5 }, 0 }, { "40_80_5", { 40, 80, 5 }, 0 }, { "same_5_5_5", { 5, 5, 5 }, 0 },
        { "same_40_40_40", { 40, 40, 40 }, 0 }, { "5_then_user_apc", { 5, 0, 0 }, 1 }, { "user_apc_first_then_5", { 5, 0, 0 }, 2 }, { "absolute_same", { -1, -1, -1 }, 0 } };
    int i, k, round;
    (void)arg;
    for (i = 0; i < 8; i++) for (round = 0; round < 3; round++) {
        HANDLE t[3];
        LARGE_INTEGER d;
        DWORD w;
        if (!CASE("%s.%d", c[i].n, round)) continue;
        g_seq[0] = 0;
        GetSystemTimeAsFileTime((FILETIME *)(void *)&d);
        if (c[i].user == 2) QueueUserAPC(user_apc, GetCurrentThread(), 9);
        for (k = 0; k < 3; k++) {
            LARGE_INTEGER v;
            t[k] = CreateWaitableTimerW(NULL, FALSE, NULL);
            v.QuadPart = c[i].due[k] < 0 ? d.QuadPart + 300000 : -10000LL * c[i].due[k];
            if (c[i].due[k]) CALL(SetWaitableTimer(t[k], &v, 0, seq_apc, (void *)(ULONG_PTR)(k + 1), FALSE));
        }
        Sleep(130);
        if (c[i].user == 1) QueueUserAPC(user_apc, GetCurrentThread(), 9);
        w = SleepEx(0, TRUE);
        ROW("order=%s wait=%lX", g_seq, w);
        for (k = 0; k < 3; k++) CloseHandle(t[k]);
    }
}

typedef struct { USHORT family; char path[108]; } Sun;
static SOCKET g_s;
static struct sockaddr_storage g_to;
static int g_tolen;
static volatile LONG g_rc, g_e, g_fin;
static DWORD WINAPI conn(void *p) { (void)p; g_rc = connect(g_s, (struct sockaddr *)&g_to, g_tolen); g_e = g_rc ? WSAGetLastError() : 0; InterlockedExchange(&g_fin, 1); return 0; }
static void grp_backlog(int arg)
{
    static const int bl[] = { 0, 1, 5, SOMAXCONN };
    WSADATA wd;
    int f, i;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);
    for (f = 0; f < 2; f++) for (i = 0; i < 4; i++) {
        SOCKET l, a[400], n2;
        int n = 0, k, len, waited = 0, nb_err, sel, so = 0, sl = sizeof so;
        u_long on = 1;
        fd_set w, x;
        struct timeval tv = { 0, 300000 };
        if (!CASE("%s.listen_%d", f ? "tcp" : "unix", bl[i])) continue;
        memset(&g_to, 0, sizeof g_to);
        l = socket(f ? AF_INET : AF_UNIX, SOCK_STREAM, 0);
        if (f) {
            struct sockaddr_in *q = (struct sockaddr_in *)(void *)&g_to;
            q->sin_family = AF_INET; q->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            g_tolen = sizeof *q;
            bind(l, (struct sockaddr *)&g_to, g_tolen);
            len = sizeof g_to;
            getsockname(l, (struct sockaddr *)&g_to, &len);
        } else {
            Sun *q = (Sun *)(void *)&g_to;
            WCHAR p[MAX_PATH], nm[16];
            _snwprintf(nm, 16, L"b%d", i);
            q->family = AF_UNIX;
            WideCharToMultiByte(CP_UTF8, 0, path_in(p, nm), -1, q->path, 107, NULL, NULL);
            g_tolen = sizeof *q;
            bind(l, (struct sockaddr *)&g_to, g_tolen);
        }
        CALL(listen(l, bl[i]));
        if (!g_ret) g_err = SEED;
        g_rc = 0; g_e = 0;
        while (n < 400) {        /* blocking connections until one waits or fails */
            HANDLE t;
            g_s = socket(f ? AF_INET : AF_UNIX, SOCK_STREAM, 0);
            g_fin = 0;
            t = CreateThread(NULL, 0, conn, NULL, 0, NULL);
            waited = WaitForSingleObject(t, 700) == WAIT_TIMEOUT;
            CloseHandle(t);
            a[n++] = g_s;
            if (waited || g_rc) break;
        }
        n2 = socket(f ? AF_INET : AF_UNIX, SOCK_STREAM, 0);
        ioctlsocket(n2, FIONBIO, &on);
        nb_err = connect(n2, (struct sockaddr *)&g_to, g_tolen) ? WSAGetLastError() : 0;
        FD_ZERO(&w); FD_ZERO(&x); FD_SET(n2, &w); FD_SET(n2, &x);
        sel = select(0, NULL, &w, &x, &tv);
        getsockopt(n2, SOL_SOCKET, SO_ERROR, (char *)&so, &sl);
        {
            LONG e = waited ? -1 : g_e;
            int late = -1;
            if (waited) { SOCKET s = accept(l, NULL, NULL); Sleep(300); late = g_fin ? (int)g_e : -2; closesocket(s); }      /* does one accept let the waiting call through? */
            ROW("connections_taken=%d next_waits=%d next_error=%ld nonblocking=%d select=%d writable=%d except=%d so_error=%d after_accept=%d", n - (waited || g_rc ? 1 : 0), waited, e, nb_err, sel, FD_ISSET(n2, &w) != 0,
                FD_ISSET(n2, &x) != 0, so, late);
        }
        closesocket(n2);
        closesocket(l);
        for (k = 0; k < n; k++) closesocket(a[k]);
        Sleep(20);
    }
}

static const Group groups[] = {
    { "left_env", grp_env, 0, 0, 10000 },
    { "order", grp_order, 0, 0, 15000 },
    { "backlog", grp_backlog, 0, 0, 40000 },
};

int main(int argc, char **argv) { (void)ROWST; (void)SKIPROW; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440left"); }
