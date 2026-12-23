/* Wave 1440 opt: select()/WSAPoll() with 0..100 sockets hold and give back a reference to each, and threads that sleep in
 * or run through system calls are woken, suspended and resumed there (i386: calls through the vDSO, glibc's path for
 * threads that cannot be cancelled): timeouts, APCs, SuspendThread and GetThreadContext, closesocket, TCP round trips, idle waits,
 * file offsets above 4 GiB. */
#include <stdio.h>
#include <string.h>
static int g_fail;
#define FD_SETSIZE 256
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#ifdef _WIN64
#define CTX(c, r) ((c).R##r)
#else
#define CTX(c, r) ((c).E##r)
#endif
#define CHECK(c, ...) do { if (!(c)) { int e_ = (int)GetLastError(); g_fail++; printf("FAIL line %d: %s (err %d): ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static ULONGLONG now_ms(void) { return GetTickCount64(); }

static void tcp_pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_in a = { 0 };
    int n = sizeof a, one = 1;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 4) && !getsockname(l, (struct sockaddr *)&a, &n), "listener");
    *c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(*c, (struct sockaddr *)&a, sizeof a), "connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "accept");
    setsockopt(*c, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    setsockopt(*s, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    closesocket(l);
}
/* the last handle closed sends a FIN at once: a select() that kept its reference would hold the socket open */
static void close_gives_fin(SOCKET dead, SOCKET peer)
{
    char b; DWORD tmo = 3000;
    CHECK(!closesocket(dead), "closesocket");
    setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof tmo);
    CHECK(recv(peer, &b, 1, 0) == 0, "no FIN: a reference to the closed socket leaked");
    closesocket(peer);
}

/* One select() or WSAPoll() on a thread that makes no Winsock call after it: the next call would find and drop a
 * reference left on the stack by the first. */
struct scan { int poll, n; SOCKET *s; HANDLE done, quit; };
static DWORD WINAPI scan_thread(void *arg)
{
    struct scan *a = arg;
    if (a->poll) {
        WSAPOLLFD p[33];
        int hole = a->n > 1 ? a->n / 2 : -1;   /* INVALID_SOCKET: marked, not counted (Win11) */
        for (int i = 0; i < a->n; i++) { p[i].fd = i == hole ? INVALID_SOCKET : a->s[i]; p[i].events = POLLRDNORM | POLLWRNORM; p[i].revents = 0; }
        CHECK(WSAPoll(p, a->n, 5000) == a->n - (hole >= 0), "WSAPoll of %d", a->n);
        for (int i = 0; i < a->n; i++) CHECK(p[i].revents == (i == hole ? POLLNVAL : POLLWRNORM), "%d of %d: %#x", i, a->n, p[i].revents);
    } else {
        fd_set w; struct timeval tv = { 5, 0 };
        FD_ZERO(&w);
        for (int i = 0; i < a->n; i++) FD_SET(a->s[i], &w);
        CHECK(select(0, NULL, &w, NULL, &tv) == a->n && (int)w.fd_count == a->n, "select of %d", a->n);
    }
    SetEvent(a->done);
    WaitForSingleObject(a->quit, INFINITE);
    return 0;
}
static void test_refs_dropped(void)
{
    static const struct { int poll, n; } k[] = { { 0, 32 }, { 0, 33 }, { 1, 1 }, { 1, 32 }, { 1, 33 } };   /* on the stack up to 32 */
    SOCKET c[33], s[33];
    for (size_t j = 0; j < sizeof k / sizeof *k && !g_fail; j++) {
        for (int i = 0; i < k[j].n; i++) tcp_pair(&c[i], &s[i]);
        struct scan a = { k[j].poll, k[j].n, s, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
        HANDLE t = CreateThread(NULL, 0, scan_thread, &a, 0, NULL);
        WaitForSingleObject(a.done, INFINITE);
        for (int i = 0; i < k[j].n && !g_fail; i++) close_gives_fin(s[i], c[i]);
        SetEvent(a.quit);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "scan thread");
        CloseHandle(t); CloseHandle(a.done); CloseHandle(a.quit);
    }
    WSAPOLLFD none = { INVALID_SOCKET, POLLRDNORM, 0 };
    WSASetLastError(0);
    CHECK(WSAPoll(&none, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK && none.revents == POLLNVAL, "WSAPoll of INVALID_SOCKET alone: %#x", none.revents);
}

static void test_select_sets(void)
{
    static const int counts[] = { 1, 2, 8, 9, 31, 32, 33, 64, 65, 100 };   /* around the stack arrays and the hash */
    static SOCKET c[100], s[100];
    struct timeval zero = { 0, 0 }, tv;
    fd_set r, w;
    FD_ZERO(&r); FD_ZERO(&w);
    tv.tv_sec = 0; tv.tv_usec = 50000;
    WSASetLastError(0);
    CHECK(select(0, NULL, NULL, NULL, &tv) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "no sets");
    WSASetLastError(0);
    CHECK(select(0, &r, &w, NULL, &tv) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "empty sets");
    for (int i = 0; i < 100; i++) tcp_pair(&c[i], &s[i]);
    for (size_t k = 0; k < sizeof counts / sizeof *counts; k++) {
        int n = counts[k];
        FD_ZERO(&r);
        for (int i = 0; i < n; i++) FD_SET(s[i], &r);
        CHECK(select(0, &r, NULL, NULL, &zero) == 0 && r.fd_count == 0, "%d idle", n);
        CHECK(send(c[n - 1], "x", 1, 0) == 1, "send");
        /* the last socket gets data; every one is writable; each is in two sets */
        FD_ZERO(&r); FD_ZERO(&w);
        for (int i = 0; i < n; i++) { FD_SET(s[i], &r); FD_SET(s[i], &w); }
        tv.tv_sec = 5; tv.tv_usec = 0;
        fd_set r1 = r;
        CHECK(select(0, &r1, NULL, NULL, &tv) == 1 && r1.fd_count == 1 && r1.fd_array[0] == s[n - 1], "%d, last readable", n);
        CHECK(tv.tv_sec == 5 && tv.tv_usec == 0, "select changed the timeout: %ld.%06ld", tv.tv_sec, tv.tv_usec);
        CHECK(select(0, &r, &w, NULL, &zero) == n + 1 && r.fd_count == 1 && (int)w.fd_count == n, "%d in two sets", n);
        char b;
        CHECK(recv(s[n - 1], &b, 1, 0) == 1 && b == 'x', "recv");
        /* a bad socket at the end: the references taken before it are given back (the closes below) */
        FD_ZERO(&r);
        for (int i = 0; i < n; i++) FD_SET(s[i], &r);
        FD_SET((SOCKET)0x7ffffff0, &r);
        WSASetLastError(0);
        CHECK(select(0, &r, NULL, NULL, &zero) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK, "%d and a bad one", n);
    }
    for (int i = 0; i < 100; i++) close_gives_fin(s[i], c[i]);
}

static void test_select_timeout(void)
{
    SOCKET c, s; fd_set r;
    struct timeval tv = { 0, 120000 };
    tcp_pair(&c, &s);
    for (int i = 0; i < 2; i++) {   /* twice with the same timeval: not counted down */
        FD_ZERO(&r); FD_SET(s, &r);
        ULONGLONG t = now_ms();
        CHECK(select(0, &r, NULL, NULL, &tv) == 0, "timeout");
        t = now_ms() - t;
        CHECK(t >= 100 && t < 3000, "120 ms took %d", (int)t);
        CHECK(tv.tv_sec == 0 && tv.tv_usec == 120000, "timeval changed");
    }
    FD_ZERO(&r); FD_SET(s, &r);
    tv.tv_sec = -1; tv.tv_usec = 0;
    WSASetLastError(0);
    CHECK(select(0, &r, NULL, NULL, &tv) == 0 && WSAGetLastError() == 0 && !r.fd_count, "negative timeout");   /* (Win11 26100 sweep162 select.idle_socket.{-1,0}) */
    DWORD ms = 150; char b;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    for (int i = 0; i < 2; i++) {
        ULONGLONG t = now_ms();
        WSASetLastError(0);
        CHECK(recv(s, &b, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT, "SO_RCVTIMEO");
        t = now_ms() - t;
        CHECK(t >= 130 && t < 3000, "150 ms took %d", (int)t);
    }
    closesocket(c); closesocket(s);
}

enum { SELECT, RECV, READ, CONDVAR, NOPS };
struct waiter { SOCKET s; int op, ms, rc, err; DWORD took; HANDLE up; ULONG_PTR sp; };
static HANDLE g_pipe, g_file; static CRITICAL_SECTION g_cs; static CONDITION_VARIABLE g_cv; static int g_go;
static volatile LONG apcs;
static void CALLBACK count_apc(ULONG_PTR x) { (void)x; InterlockedIncrement(&apcs); }
static DWORD WINAPI wait_thread(void *arg)
{
    struct waiter *w = arg;
    struct timeval tv = { w->ms / 1000, (w->ms % 1000) * 1000 };
    fd_set r; char b; DWORD n = 0;
    w->sp = (ULONG_PTR)&b;
    FD_ZERO(&r); FD_SET(w->s, &r);
    EnterCriticalSection(&g_cs);   /* whoever gets it after the event finds a CONDVAR waiter asleep */
    SetEvent(w->up);
    if (w->op != CONDVAR) LeaveCriticalSection(&g_cs);
    ULONGLONG t = now_ms();
    switch (w->op) {
    case SELECT: w->rc = select(0, &r, NULL, NULL, w->ms ? &tv : NULL); break;
    case RECV: w->rc = recv(w->s, &b, 1, 0); break;
    case READ: w->rc = ReadFile(g_pipe, &b, 1, &n, NULL) ? (int)n : -1; break;
    case CONDVAR: while (!g_go) SleepConditionVariableCS(&g_cv, &g_cs, INFINITE); w->rc = 1; LeaveCriticalSection(&g_cs); break;
    }
    w->err = WSAGetLastError();
    w->took = (DWORD)(now_ms() - t);
    return 0;
}
static HANDLE start_wait(struct waiter *w)
{
    w->up = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, wait_thread, w, 0, NULL);
    WaitForSingleObject(w->up, INFINITE);
    CloseHandle(w->up);
    EnterCriticalSection(&g_cs); LeaveCriticalSection(&g_cs);
    Sleep(50);   /* asleep in the call */
    return t;
}
static void test_wakeups(void)
{
    SOCKET c, s;
    tcp_pair(&c, &s);
    /* interrupted system calls: APCs and SuspendThread do not end the wait or stretch it */
    struct waiter w = { s, SELECT, 3000, -9, 0, 0, NULL, 0 };   /* (long: the rounds end well before it on a loaded machine too) */
    HANDLE t = start_wait(&w);
    for (int i = 0; i < 20; i++) {
        CONTEXT ctx = { 0 };
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(QueueUserAPC(count_apc, t, 0), "QueueUserAPC");
        CHECK(SuspendThread(t) == 0 && GetThreadContext(t, &ctx) && ResumeThread(t) == 1, "suspend/resume %d", i);
        Sleep(5);
    }
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "select never timed out");
    CloseHandle(t);
    CHECK(w.rc == 0 && w.took >= 2970 && w.took < 5000, "rc %d after %d ms", w.rc, (int)w.took);
    CHECK(apcs == 20, "%d APCs ran", (int)apcs);
    closesocket(c); closesocket(s);
    /* closesocket from another thread ends both kinds of wait */
    for (int op = SELECT; op <= RECV; op++) {
        tcp_pair(&c, &s);
        struct waiter x = { s, op, 0, -9, 0, 0, NULL, 0 };
        t = start_wait(&x);
        CHECK(!closesocket(s), "closesocket");
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "op %d slept on after closesocket", op);
        CloseHandle(t);
        if (op == RECV) CHECK(x.rc == SOCKET_ERROR && (x.err == WSAEINTR || x.err == WSAECONNABORTED), "recv: %d, error %d", x.rc, x.err);
        else CHECK(x.rc == 1, "select: %d, error %d", x.rc, x.err);
        closesocket(c);
    }
}

/* Stops t and looks at it. A thread on a system call stops there; one the runtime took to be inside libc would be asked
 * again for 5 s. The context is the program's: code of a module, a stack pointer below the thread's local variable. */
static void suspend_round(HANDLE t, const char *what, ULONG_PTR sp)
{
    CONTEXT x = { 0 }; HMODULE m = NULL;
    x.ContextFlags = CONTEXT_FULL;
    ULONGLONG t0 = now_ms();
    CHECK(SuspendThread(t) == 0 && GetThreadContext(t, &x), "%s: suspend", what);
    t0 = now_ms() - t0;
    CHECK(t0 < 3000, "%s: stopping it took %d ms", what, (int)t0);
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)CTX(x, ip), &m), "%s: pc %p is in no module", what, (void *)CTX(x, ip));
    CHECK(CTX(x, sp) <= sp && sp - CTX(x, sp) < 0x10000, "%s: sp %p, a local at %p", what, (void *)CTX(x, sp), (void *)sp);
    CHECK(SetThreadContext(t, &x), "%s: SetThreadContext", what);
    CHECK(ResumeThread(t) == 1, "%s: resume", what);
}
static const char *const op_name[NOPS] = { "select", "recv", "ReadFile", "condition variable" };
static void test_suspend_blocked(void)
{
    SOCKET c, s; HANDLE wr; DWORD n; char b;
    tcp_pair(&c, &s);
    CHECK(CreatePipe(&g_pipe, &wr, NULL, 0), "CreatePipe");
    for (int op = 0; op < NOPS; op++) {
        struct waiter w = { s, op, 0, -9, 0, 0, NULL, 0 };
        HANDLE t = start_wait(&w);
        for (int i = 0; i < 20; i++) suspend_round(t, op_name[op], w.sp);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: a suspension ended the wait", op_name[op]);
        /* what it waits for comes while it is suspended */
        CHECK(SuspendThread(t) == 0, "SuspendThread");
        if (op == READ) CHECK(WriteFile(wr, "y", 1, &n, NULL), "WriteFile");
        else if (op == CONDVAR) { EnterCriticalSection(&g_cs); g_go = 1; LeaveCriticalSection(&g_cs); WakeConditionVariable(&g_cv); }
        else CHECK(send(c, "y", 1, 0) == 1, "send");
        CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT, "%s: ran while suspended", op_name[op]);
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && w.rc == 1, "%s after resume: %d", op_name[op], w.rc);
        CloseHandle(t);
        if (op == SELECT) CHECK(recv(s, &b, 1, 0) == 1, "recv");
    }
    CloseHandle(g_pipe); CloseHandle(wr);
    closesocket(c); closesocket(s);
}
/* the same for a thread that makes short calls all the time: stopped before, on and after them */
struct caller { SOCKET s; int op; volatile LONG stop, calls, bad; volatile ULONG_PTR sp; };
static DWORD WINAPI call_thread(void *arg)
{
    struct caller *a = arg;
    char b[16]; DWORD n;
    a->sp = (ULONG_PTR)b;
    for (; !a->stop; a->calls++) {
        if (a->op == SELECT) {
            struct timeval zero = { 0, 0 }; fd_set r;
            FD_ZERO(&r); FD_SET(a->s, &r);
            a->bad += select(0, &r, NULL, NULL, &zero) != 0;
        } else if (a->op == RECV) a->bad += recv(a->s, b, 1, 0) != SOCKET_ERROR || WSAGetLastError() != WSAEWOULDBLOCK;
        else a->bad += SetFilePointer(g_file, 0, NULL, FILE_BEGIN) != 0 || !ReadFile(g_file, b, sizeof b, &n, NULL) || n != sizeof b;
    }
    return 0;
}
static void test_suspend_busy(void)
{
    SOCKET c, s; u_long on = 1; DWORD n;
    WCHAR dir[MAX_PATH], name[MAX_PATH];
    tcp_pair(&c, &s);
    CHECK(!ioctlsocket(s, FIONBIO, &on), "FIONBIO");
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"sel", 0, name);
    g_file = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(WriteFile(g_file, op_name, 16, &n, NULL) && n == 16, "WriteFile");
    for (int op = SELECT; op <= READ; op++) {
        struct caller a = { s, op, 0, 0, 0, 0 };
        HANDLE t = CreateThread(NULL, 0, call_thread, &a, 0, NULL);
        while (!a.calls) Sleep(1);
        for (int i = 0; i < 100; i++) suspend_round(t, op_name[op], a.sp);
        CHECK(SuspendThread(t) == 0, "SuspendThread");
        LONG was = a.calls;
        Sleep(5);
        CHECK(a.calls == was, "%s: ran while suspended", op_name[op]);
        a.stop = 1;
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && !a.bad, "%s: %d of %d calls failed", op_name[op], (int)a.bad, (int)a.calls);
        CloseHandle(t);
    }
    CloseHandle(g_file);
    closesocket(c); closesocket(s);
}

static DWORD WINAPI echo_thread(void *arg)
{
    SOCKET s = *(SOCKET *)arg;
    char b[64]; int n;
    while ((n = recv(s, b, sizeof b, 0)) > 0) if (send(s, b, n, 0) != n) break;
    if (!n) send(s, "bye", 3, 0);   /* after the peer's FIN the other direction still works */
    shutdown(s, SD_SEND);
    return (DWORD)n;
}
static void test_tcp(void)
{
    SOCKET c, s; DWORD code = 99, tmo = 10000;
    char tx[64], rx[64];
    tcp_pair(&c, &s);
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof tmo);
    HANDLE t = CreateThread(NULL, 0, echo_thread, &s, 0, NULL);
    for (int i = 0; i < 2000 && !g_fail; i++) {
        memset(tx, i, sizeof tx);
        CHECK(send(c, tx, sizeof tx, 0) == sizeof tx, "send %d", i);
        for (int got = 0; got < (int)sizeof rx;) { int n = recv(c, rx + got, sizeof rx - got, 0); CHECK(n > 0, "recv %d", i); if (n <= 0) break; got += n; }
        CHECK(!memcmp(tx, rx, sizeof rx), "round trip %d", i);
    }
    CHECK(!shutdown(c, SD_SEND), "shutdown");
    int got = 0, n;
    while (got < 3 && (n = recv(c, rx + got, 3 - got, 0)) > 0) got += n;
    CHECK(got == 3 && !memcmp(rx, "bye", 3), "half-closed receive: %d", got);
    CHECK(recv(c, rx, 1, 0) == 0, "FIN");
    WSASetLastError(0);
    CHECK(send(c, "z", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN, "send after shutdown");
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0, "echo thread %d", (int)code);
    CloseHandle(t);
    closesocket(c); closesocket(s);
}
/* a blocked recv sleeps: it uses next to no processor time */
static void test_idle_cpu(void)
{
    SOCKET c, s; FILETIME cr, ex, k, u;
    tcp_pair(&c, &s);
    struct waiter w = { s, RECV, 0, -9, 0, 0, NULL, 0 };
    HANDLE t = start_wait(&w);
    Sleep(400);
    CHECK(GetThreadTimes(t, &cr, &ex, &k, &u), "GetThreadTimes");
    CHECK(k.dwLowDateTime + u.dwLowDateTime < 1000000, "an idle recv used %d us", (int)((k.dwLowDateTime + u.dwLowDateTime) / 10));
    send(c, "q", 1, 0);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && w.rc == 1, "recv %d", w.rc);
    CloseHandle(t); closesocket(c); closesocket(s);
}

static void test_big_offsets(void)
{
    static const LONGLONG at[] = { 0x7b, 0x7ffffff0LL, 0xfffffffeLL, 0x10000007bLL, 0x18000007bLL };   /* 2 and 4 GiB crossed; low words that repeat */
    WCHAR dir[MAX_PATH], name[MAX_PATH]; DWORD n; char b[16], want[16]; LARGE_INTEGER p, size;
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"sys", 0, name);
    HANDLE f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile");
    CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL), "FSCTL_SET_SPARSE");
    for (int i = 0; i < 5; i++) {
        OVERLAPPED o = { 0 };
        o.Offset = (DWORD)at[i]; o.OffsetHigh = (DWORD)(at[i] >> 32);
        memset(want, 'A' + i, sizeof want);
        CHECK(WriteFile(f, want, sizeof want, &n, &o) && n == sizeof want, "write %d", i);
    }
    CHECK(GetFileSizeEx(f, &size) && size.QuadPart == at[4] + 16, "size %lx:%08lx", size.HighPart, size.LowPart);
    for (int i = 0; i < 5; i++) {
        OVERLAPPED o = { 0 };
        o.Offset = (DWORD)at[i]; o.OffsetHigh = (DWORD)(at[i] >> 32);
        memset(want, 'A' + i, sizeof want); memset(b, 0, sizeof b);
        CHECK(ReadFile(f, b, sizeof b, &n, &o) && n == sizeof b && !memcmp(b, want, sizeof b), "read %d at an offset", i);
        p.QuadPart = at[i]; memset(b, 0, sizeof b);
        CHECK(SetFilePointerEx(f, p, NULL, FILE_BEGIN) && ReadFile(f, b, sizeof b, &n, NULL) && n == sizeof b && !memcmp(b, want, sizeof b), "read %d at the pointer", i);
    }
    CloseHandle(f);
}

int main(void)
{
    WSADATA d;
    CHECK(!WSAStartup(0x202, &d), "WSAStartup");
    InitializeCriticalSection(&g_cs);
    test_select_sets(); test_refs_dropped(); test_select_timeout(); test_wakeups(); test_suspend_blocked(); test_suspend_busy(); test_tcp(); test_idle_cpu(); test_big_offsets();
    WSACleanup();
    if (!g_fail) printf("TEST_OPT_WS2_SELECT_1440 OK\n");
    return g_fail != 0;
}
