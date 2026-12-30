/*
 * The clock of KUSER_SHARED_DATA while the program pauses (src/kuser.cpp).
 *
 * Bug: the thread that keeps the page's times woke 1000 times a second in every Titania process, whether anything
 * could read them or not: 10000 times a second for a session with one waiting program (services.exe, its hosts and
 * explorer.exe are processes, too).
 *  - idle: a waiting program, one that waits for messages, one whose thread TerminateThread ended while it ran, and the
 *    session's service hosts hardly wake up;
 *  - and yet the page never stands still for a thread that runs: after a pause its times are current with the first
 *    read, whether the program waited in a Windows wait, was blocked in a read or on a socket or runs a timer's
 *    callback (Windows 11: InterruptTime is at most 2 ms old), and also after a wait that the clock does not know;
 *    they never go back, before and after a pause,
 *    timeBeginPeriod and timeEndPeriod; with timeBeginPeriod(1) they tick on through a pause;
 *  - another process' page shows the running time, as on Windows, where it is one page for all.
 * The parts are processes of their own, side by side.
 */
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* how often the threads of a process went to sleep or lost the CPU so far (Linux' counts). Not this thread: it reads
 * files, and sleeps when they are not in memory */
static ULONGLONG switches(DWORD pid)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW fd; ULONGLONG sum = 0; char l[256];
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\*", linux_id(pid));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "/proc/%lu/task", pid);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.' || wcstoul(fd.cFileName, NULL, 10) == linux_id(GetCurrentThreadId())) continue;
        swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%ls\\status", linux_id(pid), fd.cFileName);
        FILE *s = _wfopen(p, L"r");
        while (s && fgets(l, sizeof l, s)) { char *v = strstr(l, "voluntary_ctxt_switches:"); if (v) sum += _strtoui64(v + 24, NULL, 10); }
        if (s) fclose(s);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return sum;
}

/* the page read as native code reads it */
static ULONGLONG ksystem_time(const volatile BYTE *k)
{
    const volatile ULONG *p = (const volatile ULONG *)k; ULONG hi, lo;
    do { hi = p[1]; lo = p[0]; } while (hi != p[2]);
    return (ULONGLONG)hi << 32 | lo;
}
#define PAGE ((const volatile BYTE *)0x7FFE0000)
static ULONGLONG page_it(void) { return ksystem_time(PAGE + 0x008); }
static ULONGLONG page_ticks(void) { return ksystem_time(PAGE + 0x320); }
static void (WINAPI *it_precise)(ULONGLONG *), (WINAPI *it_api)(ULONGLONG *);
static ULONGLONG now(void) { ULONGLONG t; it_precise(&t); return t; }
/* how far the page is behind the clock, in ms; the clock is read first, so a preemption in between hides nothing */
static double lag(void) { ULONGLONG t = now(), p = page_it(); return p < t ? (double)(t - p) / 10000 : 0; }

static void test_hosts(void)
{
    struct { DWORD pid; char name[40]; ULONGLONG n; } h[32];
    int hosts = 0;
    PROCESSENTRY32 e = { sizeof e };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    for (BOOL ok = Process32First(s, &e); ok && hosts < 32; ok = Process32Next(s, &e))
        if (!_stricmp(e.szExeFile, "services.exe") || !_stricmp(e.szExeFile, "svchost.exe") || !_stricmp(e.szExeFile, "explorer.exe")) {
            h[hosts].pid = e.th32ProcessID;
            lstrcpynA(h[hosts++].name, e.szExeFile, sizeof h[0].name);
        }
    CloseHandle(s);
    CHECK(hosts >= 3, "%d service hosts", hosts);
    for (int i = 0; i < hosts; i++) h[i].n = switches(h[i].pid);
    ULONGLONG n, most = 0;
    Sleep(500);
    for (int i = 0; i < hosts; i++) {
        n = switches(h[i].pid) - h[i].n;
        if (n > most) most = n;
        CHECK(n <= 20, "%s (%lu) woke up %llu times in half a second", h[i].name, h[i].pid, n);
    }
    printf("switches in half a second: %d service hosts at most %llu each\n", hosts, most);
}

/* asked for: the clock interrupt comes every millisecond, also while the program waits */
static void test_period(void)
{
    DWORD me = GetCurrentProcessId();
    CHECK(timeBeginPeriod(1) == TIMERR_NOERROR, "timeBeginPeriod");
    ULONGLONG a = switches(me), n;
    Sleep(300);
    n = switches(me) - a;
    CHECK(n >= 150, "timeBeginPeriod(1): %llu ticks in 0.3 s", n);
    CHECK(timeEndPeriod(1) == TIMERR_NOERROR, "timeEndPeriod");
}

/* Programs that go into one wait and stay there. Another process counts: one that counts its own wake-ups reads files
 * before and after its wait, and the clock rightly runs for that (bug of this test: 191 of 120 on a busy computer). */
static const char *const idle_in[] = { "Sleep", "GetMessage", "timeEndPeriod", "TerminateThread" };
enum { IDLES = sizeof idle_in / sizeof *idle_in };
static HANDLE idle_event(int i) { char n[32]; sprintf(n, "tt_clock_idle_%d", i); return CreateEventA(NULL, TRUE, FALSE, n); }
/* a thread that TerminateThread ended while it ran is in no wait, and never will be */
static volatile LONG go_on = 1;
static DWORD WINAPI run_on(void *began) { SetEvent(began); while (go_on) YieldProcessor(); return 0; }
static int idle(int i)
{
    MSG m;
    if (i == 1) {
        HWND w = CreateWindowA("STATIC", "idle", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "window");
        SetTimer(w, 1, 20000, NULL);
        SetEvent(idle_event(i));
        while (GetMessageA(&m, NULL, 0, 0) > 0 && m.message != WM_TIMER) DispatchMessageA(&m);
        return fails;
    }
    if (i == 2) CHECK(timeBeginPeriod(1) == TIMERR_NOERROR && timeEndPeriod(1) == TIMERR_NOERROR, "timeBeginPeriod, timeEndPeriod");
    if (i == 3) {
        HANDLE began = CreateEventA(NULL, FALSE, FALSE, NULL), t = CreateThread(NULL, 0, run_on, began, 0, NULL);
        CHECK(WaitForSingleObject(began, 10000) == WAIT_OBJECT_0 && TerminateThread(t, 0) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "TerminateThread: %lu", GetLastError());
    }
    if (!fails) SetEvent(idle_event(i));
    Sleep(20000);   /* (the part "idle" ends it) */
    return fails;
}

/* the times never go back and keep up with QPC while this thread spins */
static ULONGLONG last[6];
static void spin(const char *when)
{
    static const char *const name[6] = { "InterruptTime", "TickCount", "InterruptTime - InterruptTimeBias", "QueryInterruptTime", "GetTickCount64", "QueryUnbiasedInterruptTime" };
    LARGE_INTEGER q0, q1, q2, q; QueryPerformanceCounter(&q0);   /* around the first and around the last readings */
    ULONGLONG first[6], v[6];
    int back = 0, late = 0, reads = 0, ahead = 0;
    double worst = 0;
    do {
        QueryPerformanceCounter(&q2);
        v[0] = page_it(); v[1] = page_ticks(); v[2] = page_it() - *(const volatile ULONGLONG *)(PAGE + 0x3B0);
        it_api(&v[3]); v[4] = GetTickCount64(); QueryUnbiasedInterruptTime(&v[5]);
        if (v[1] > v[4]) ahead++;
        for (int i = 0; i < 6; i++) {
            if (v[i] < last[i] && !back++) printf("%s, %s went back from %llu to %llu\n", when, name[i], last[i], v[i]);
            last[i] = v[i];
        }
        if (!reads++) { memcpy(first, v, sizeof first); QueryPerformanceCounter(&q1); }
        double l = lag();
        if (l > 5) late++;
        if (l > worst) worst = l;
        QueryPerformanceCounter(&q);
    } while (q.QuadPart - q0.QuadPart < 600000);   /* 60 ms */
    double least = (double)(q2.QuadPart - q1.QuadPart) / 10000, most = (double)(q.QuadPart - q0.QuadPart) / 10000;
    CHECK(!back && !ahead, "%s: %d steps back, %d times ahead of GetTickCount64", when, back, ahead);
    CHECK(late <= reads / 5, "%s: %d of %d reads more than 5 ms behind (worst %.1f)", when, late, reads, worst);
    for (int i = 0; i < 6; i++) {
        double d = i == 1 || i == 4 ? (double)(v[i] - first[i]) : (double)(v[i] - first[i]) / 10000;
        CHECK(d >= least - 17 && d <= most + 17, "%s: %s advanced %.1f ms in %.1f to %.1f ms", when, name[i], d, least, most);
    }
}

static void test_spins(void)
{
    spin("at first");
    Sleep(100); spin("after a pause");
    timeBeginPeriod(1); spin("after timeBeginPeriod(1)");
    Sleep(100); spin("after a pause with timeBeginPeriod(1)");
    timeEndPeriod(1); spin("after timeEndPeriod(1)");
    Sleep(100); spin("after a pause after timeEndPeriod(1)");
    timeBeginPeriod(10); Sleep(100); timeEndPeriod(10); spin("after a pause with timeBeginPeriod(10)");
}

/* the first read after a pause: 20 waits that end at any point of the 15.6 ms */
static void test_pauses(void)
{
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    int late = 0; double worst = 0;
    for (int i = 0; i < 20; i++) {
        if (i & 1) Sleep(40 + i); else WaitForSingleObject(ev, 40 + i);
        double l = lag();
        if (l > 5) late++;
        if (l > worst) worst = l;
    }
    printf("first read after a pause: at most %.2f ms behind\n", worst);
    CHECK(late <= 2, "after %d of 20 pauses the page was more than 5 ms behind (worst %.1f)", late, worst);
    CloseHandle(ev);
}

/* blocked in a read from a pipe or on a socket: another process writes, so no other thread here wakes up */
static HANDLE start(const char *what, HANDLE output)
{
    char cmd[MAX_PATH + 32], me[MAX_PATH];
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, what);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (output) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = output; }
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess %s: %lu", what, GetLastError());
    if (!ok) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void test_idle(void)
{
    HANDLE p[IDLES]; DWORD pid[IDLES]; ULONGLONG n[IDLES]; char what[16];
    int k, busy = 1;
    for (int i = 0; i < IDLES; i++) { idle_event(i); sprintf(what, "waits-in %d", i); p[i] = start(what, NULL); pid[i] = GetProcessId(p[i]); }
    for (int i = 0; i < IDLES; i++) CHECK(p[i] && WaitForSingleObject(idle_event(i), 10000) == WAIT_OBJECT_0, "%s: the program does not begin to wait", idle_in[i]);
    for (k = 0; busy && k < 50 && !fails; k++) {   /* until each is in its wait and the clock has slowed down */
        for (int i = 0; i < IDLES; i++) n[i] = switches(pid[i]);
        Sleep(100);
        busy = 0;
        for (int i = 0; i < IDLES; i++) if (switches(pid[i]) - n[i] > 20) { busy = 1; if (k == 49) CHECK(0, "%s: the clock has not slowed down after 5 s", idle_in[i]); }
    }
    for (int i = 0; i < IDLES; i++) n[i] = switches(pid[i]);
    Sleep(500);
    for (int i = 0; i < IDLES; i++) n[i] = switches(pid[i]) - n[i];
    printf("switches in half a second:");
    for (int i = 0; i < IDLES; i++) printf(" %s %llu", idle_in[i], n[i]);
    printf("\n");
    for (int i = 0; i < IDLES; i++) {
        CHECK(n[i] <= 120, "%s: a waiting program woke up %llu times in half a second", idle_in[i], n[i]);
        CHECK(n[i] >= 10, "%s: %llu wake-ups in half a second: the program is not there", idle_in[i], n[i]);
        if (p[i]) { TerminateProcess(p[i], 9); CloseHandle(p[i]); }
    }
}
static struct sockaddr_in local(int port)
{
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
struct late { int n; double worst; };
static void note(struct late *t) { double l = lag(); if (l > 5) t->n++; if (l > t->worst) t->worst = l; }
static void test_blocked(void)
{
    WSADATA wd; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE r, w; char what[32], b[16];
    struct sockaddr_in a = local(0); int len = sizeof a;
    CHECK(!WSAStartup(0x202, &wd), "WSAStartup");
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !getsockname(s, (struct sockaddr *)&a, &len), "bind: %d", WSAGetLastError());
    CHECK(CreatePipe(&r, &w, &sa, 0), "pipe");
    snprintf(what, sizeof what, "late %d", ntohs(a.sin_port));
    HANDLE p = start(what, w);
    CloseHandle(w);
    if (!p) return;
    struct late file = { 0 }, sock = { 0 }; DWORD got;
    for (int i = 0; i < 6; i++) {
        CHECK(ReadFile(r, b, 1, &got, NULL) && got == 1, "read %d: %lu", i, GetLastError());
        note(&file);
        fd_set f; FD_ZERO(&f); FD_SET(s, &f);
        int n = i & 1 ? select(0, &f, NULL, NULL, NULL) : recv(s, b, 1, 0);
        note(&sock);
        CHECK(n == 1 && (!(i & 1) || recv(s, b, 1, 0) == 1), "socket %d: %d", i, WSAGetLastError());
    }
    printf("first read after a blocked ReadFile: at most %.2f ms behind, after recv and select %.2f\n", file.worst, sock.worst);
    CHECK(file.n <= 1, "after %d of 6 reads the page was more than 5 ms behind (worst %.1f)", file.n, file.worst);
    CHECK(sock.n <= 1, "after %d of 6 waits for a socket the page was more than 5 ms behind (worst %.1f)", sock.n, sock.worst);
    WaitForSingleObject(p, 10000);
    CloseHandle(p); CloseHandle(r); closesocket(s);
}
static int late(int port)
{
    WSADATA wd; WSAStartup(0x202, &wd);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = local(port); DWORD n;
    for (int i = 0; i < 6; i++) {
        Sleep(50); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "x", 1, &n, NULL);
        Sleep(50); sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
    }
    return 0;
}

/* Waits that another process ends 50 ms after they began, six rounds of the kinds first to end - 1; nothing else runs
 * in this process meanwhile. (Bug: their ends were not known to the clock.) */
#define ROUNDS 6
enum { W_RESULT, W_LOCK, W_READ, W_NAMED, W_DIR, W_FLUSH, W_WORKER, KINDS };
static const struct { int first, end; } group[] = { { W_RESULT, W_NAMED }, { W_NAMED, W_WORKER }, { W_WORKER, KINDS } };
static struct wait { const char *name; struct late late; int waited; } waits[KINDS] = {
    { "WSAGetOverlappedResult" }, { "LockFileEx" }, { "ReadFile of a write larger than the pipe" }, { "WaitNamedPipe" },
    { "ReadDirectoryChangesW" }, { "FlushFileBuffers" }, { "a new thread pool worker's start" }
};
/* the event of a group: the other process is ready (what 0), the next wait begins (1) */
static HANDLE event(int g, int what) { char n[32]; sprintf(n, "tt_clock_%d_%d", g, what); return CreateEventA(NULL, FALSE, FALSE, n); }
static void temp_name(char *p, const char *name) { GetTempPathA(MAX_PATH, p); strcat(p, name); }
static OVERLAPPED region(int i) { OVERLAPPED o = { 0 }; o.Offset = i; return o; }
static HANDLE pipe_client(const char *name, DWORD access)
{
    HANDLE h = CreateFileA(name, access, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s: %lu", name, GetLastError());
    return h;
}
static HANDLE pipe_server(const char *name, DWORD access)
{
    HANDLE h = CreateNamedPipeA(name, access | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s: %lu", name, GetLastError());
    return h;
}
static int peer(int g, int port)
{
    static char data[8192];
    char n[MAX_PATH]; DWORD got; HANDLE lock, rd = NULL, wr = NULL, busy[ROUNDS], ev[ROUNDS];
    OVERLAPPED o[ROUNDS] = { 0 }, c = { 0 }, f;
    WSADATA wd; WSAStartup(0x202, &wd);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = local(port);
    temp_name(n, "tt_clock_lock");
    lock = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (g == 0) wr = pipe_server("\\\\.\\pipe\\tt_clock_read", PIPE_ACCESS_OUTBOUND);
    if (g == 1) rd = pipe_server("\\\\.\\pipe\\tt_clock_flush", PIPE_ACCESS_INBOUND);
    for (int i = 0; i < ROUNDS; i++) {
        f = region(i);
        if (g == 0) CHECK(LockFileEx(lock, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &f), "the first lock: %lu", GetLastError());
        sprintf(n, "\\\\.\\pipe\\tt_clock_busy_%d", i);
        if (g == 1) { busy[i] = pipe_server(n, PIPE_ACCESS_DUPLEX); pipe_client(n, GENERIC_READ); }
        sprintf(n, "tt_clock_event_%d", i);
        ev[i] = CreateEventA(NULL, FALSE, FALSE, n);
        o[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    }
    c.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE begins = event(g, 1);
    SetEvent(event(g, 0));
    for (int i = 0; i < ROUNDS; i++) for (int k = group[g].first; k < group[g].end; k++) {
        BOOL ok = TRUE;
        if (g < 2 && WaitForSingleObject(begins, 10000)) { CHECK(0, "round %d, %s does not begin", i, waits[k].name); return fails; }
        Sleep(50);
        switch (k) {
        case W_RESULT: ok = sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == 1; break;
        case W_LOCK: ok = UnlockFile(lock, i, 0, 1, 0); break;
        case W_READ: ok = WriteFile(wr, data, sizeof data, NULL, &o[i]) || GetLastError() == ERROR_IO_PENDING; break;
        case W_NAMED: ok = DisconnectNamedPipe(busy[i]) && (ConnectNamedPipe(busy[i], &o[i]) || GetLastError() == ERROR_IO_PENDING); break;
        case W_DIR: temp_name(n, "tt_clock_dir\\x"); n[strlen(n) - 1] = '0' + i; ok = CreateDirectoryA(n, NULL);
            /* a change before the first call of all is not told: again, until the next wait begins */
            for (int again = 0; again < 10 && ok && WaitForSingleObject(begins, 1000); again++) ok = RemoveDirectoryA(n) && CreateDirectoryA(n, NULL);
            SetEvent(begins);
            break;
        case W_FLUSH: ok = (ReadFile(rd, data, 100, NULL, &c) || GetLastError() == ERROR_IO_PENDING) && !WaitForSingleObject(c.hEvent, 10000) && GetOverlappedResult(rd, &c, &got, FALSE) && got == 100; break;
        case W_WORKER: ok = SetEvent(ev[i]); break;
        }
        CHECK(ok, "round %d, %s: %lu", i, waits[k].name, GetLastError());
    }
    Sleep(1000);   /* (the parent ends it) */
    return fails;
}
/* each callback finds the workers before it busy, so it runs on a new one */
static HANDLE all_called;
static void CALLBACK on_event(void *i, BOOLEAN timed_out)
{
    note(&waits[W_WORKER].late);
    waits[W_WORKER].waited++;
    CHECK(!timed_out, "event %d", (int)(INT_PTR)i);
    if ((INT_PTR)i == ROUNDS - 1) SetEvent(all_called); else WaitForSingleObject(all_called, 5000);
}
static void test_waits(int g)
{
    char n[MAX_PATH], b[8192]; DWORD got, fl; HANDLE lock, dir, rd = NULL, wr = NULL, w[ROUNDS];
    WSADATA wd; WSAStartup(0x202, &wd);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = local(0); int len = sizeof a;
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !getsockname(s, (struct sockaddr *)&a, &len), "bind: %d", WSAGetLastError());
    temp_name(n, "tt_clock_lock");
    lock = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    temp_name(n, "tt_clock_dir");
    if (g == 1) CreateDirectoryA(n, NULL);
    dir = CreateFileA(n, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    all_called = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < ROUNDS; i++) {
        sprintf(n, "tt_clock_event_%d", i);
        if (g == 2) CHECK(RegisterWaitForSingleObject(&w[i], CreateEventA(NULL, FALSE, FALSE, n), on_event, (void *)(INT_PTR)i, INFINITE, WT_EXECUTEONLYONCE), "RegisterWaitForSingleObject: %lu", GetLastError());
    }
    HANDLE ready = event(g, 0), begins = event(g, 1);
    sprintf(n, "peer %d %d", g, ntohs(a.sin_port));
    HANDLE p = start(n, NULL);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0, "the other process");
    if (g == 0) rd = pipe_client("\\\\.\\pipe\\tt_clock_read", GENERIC_READ);
    if (g == 1) wr = pipe_client("\\\\.\\pipe\\tt_clock_flush", GENERIC_WRITE);
    if (g == 2) CHECK(WaitForSingleObject(all_called, 5000) == WAIT_OBJECT_0, "the thread pool's callbacks");
    for (int i = 0; g < 2 && i < ROUNDS; i++) for (int k = group[g].first; k < group[g].end; k++) {
        BOOL ok = FALSE; OVERLAPPED o = { 0 }; WSABUF wb = { 1, b };
        ULONGLONG t0 = GetTickCount64();
        SetEvent(begins);
        switch (k) {
        case W_RESULT: fl = 0; ok = (!WSARecv(s, &wb, 1, NULL, &fl, &o, NULL) || WSAGetLastError() == WSA_IO_PENDING) && WSAGetOverlappedResult(s, &o, &got, TRUE, &fl) && got == 1; break;
        case W_LOCK: o = region(i); ok = LockFileEx(lock, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &o); break;
        case W_READ: ok = ReadFile(rd, b, sizeof b, &got, NULL) && got == sizeof b; break;
        case W_NAMED: sprintf(n, "\\\\.\\pipe\\tt_clock_busy_%d", i); ok = WaitNamedPipeA(n, 5000); break;
        case W_DIR: ok = ReadDirectoryChangesW(dir, b, sizeof b, FALSE, FILE_NOTIFY_CHANGE_DIR_NAME, &got, NULL, NULL) && got; break;
        case W_FLUSH: ok = WriteFile(wr, b, 100, &got, NULL) && FlushFileBuffers(wr); break;
        }
        note(&waits[k].late);
        waits[k].waited += GetTickCount64() - t0 >= 5;
        CHECK(ok, "round %d, %s: %lu", i, waits[k].name, GetLastError());
    }
    for (int k = group[g].first; k < group[g].end; k++) {
        printf("first read after %s: at most %.2f ms behind\n", waits[k].name, waits[k].late.worst);
        CHECK(waits[k].waited >= 4, "%s waited %d times", waits[k].name, waits[k].waited);
        CHECK(waits[k].late.n <= 1, "after %d of 6 the page was more than 5 ms behind (worst %.1f): %s", waits[k].late.n, waits[k].late.worst, waits[k].name);
    }
    if (p) { TerminateProcess(p, 0); WaitForSingleObject(p, 5000); CloseHandle(p); }
    CloseHandle(dir); CloseHandle(lock);
    for (int i = 0; g == 1 && i < ROUNDS; i++) { temp_name(n, "tt_clock_dir\\x"); n[strlen(n) - 1] = '0' + i; RemoveDirectoryA(n); }
}
static void test_waits_0(void) { test_waits(0); }
static void test_waits_1(void) { test_waits(1); }
/* a wait that nobody told the clock about, as a driver's: made by a test hook */
static void test_unknown(void)
{
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    struct late t = { 0 };
    for (int i = 0; i < ROUNDS; i++) { CHECK(hook && !hook(56, 40 + i), "run with TITANIA_TEST_HOOKS=1"); note(&t); }
    printf("first read after a wait that the clock does not know: at most %.2f ms behind\n", t.worst);
    CHECK(t.n <= 1, "after %d of 6 waits that the clock does not know the page was more than 5 ms behind (worst %.1f)", t.n, t.worst);
    test_waits(2);
}

/* the callbacks of the two kinds of timers, 50 ms apart from each other */
static struct late queue_timer, media_timer;
static volatile LONG queue_calls, media_calls;
static void CALLBACK on_queue_timer(void *p, BOOLEAN fired) { (void)p; (void)fired; if (InterlockedIncrement(&queue_calls) <= 6) note(&queue_timer); }
static void CALLBACK on_media_timer(UINT id, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)id; (void)m; (void)u; (void)a; (void)b; if (InterlockedIncrement(&media_calls) <= 6) note(&media_timer); }
static void test_timers(void)
{
    HANDLE t;
    CHECK(CreateTimerQueueTimer(&t, NULL, on_queue_timer, NULL, 50, 100, WT_EXECUTEDEFAULT), "CreateTimerQueueTimer: %lu", GetLastError());
    UINT id = timeSetEvent(100, 20, on_media_timer, 0, TIME_PERIODIC | TIME_CALLBACK_FUNCTION);
    CHECK(id, "timeSetEvent");
    Sleep(680);
    timeKillEvent(id);
    CHECK(DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE), "DeleteTimerQueueTimer: %lu", GetLastError());
    printf("first read in a timer's callback: at most %.2f ms behind (%ld calls), timeSetEvent %.2f (%ld)\n", queue_timer.worst, queue_calls, media_timer.worst, media_calls);
    CHECK(queue_calls >= 4 && media_calls >= 4, "%ld and %ld calls in 0.68 s", queue_calls, media_calls);
    CHECK(queue_timer.n <= 1, "in %d of 6 timer callbacks the page was more than 5 ms behind (worst %.1f)", queue_timer.n, queue_timer.worst);
    CHECK(media_timer.n <= 1, "in %d of 6 callbacks of timeSetEvent the page was more than 5 ms behind (worst %.1f)", media_timer.n, media_timer.worst);
}

static void test_other_process(void)
{
    DWORD pid = 0;
    PROCESSENTRY32 e = { sizeof e };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    for (BOOL ok = Process32First(s, &e); ok && !pid; ok = Process32Next(s, &e)) if (!_stricmp(e.szExeFile, "services.exe")) pid = e.th32ProcessID;
    CloseHandle(s);
    /* services.exe runs at System IL (0x4000): opening it with PROCESS_VM_READ requires SeDebugPrivilege on Win11. */
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) {
        TOKEN_PRIVILEGES tp = { 1, { { { 20, 0 } /* SeDebugPrivilege */, SE_PRIVILEGE_ENABLED } } };
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
        CloseHandle(tok);
    }
    HANDLE p = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    CHECK(p != NULL, "services.exe %lu: %lu", pid, GetLastError());
    BYTE k[0x330]; SIZE_T got = 0;
    for (int i = 0; p && i < 2; i++) {
        ULONGLONG before = now();
        CHECK(ReadProcessMemory(p, (void *)0x7FFE0000, k, sizeof k, &got) && got == sizeof k, "read %d: %lu", i, GetLastError());
        ULONGLONG t = ksystem_time(k + 8);
        CHECK(t <= now() && t + 400000 >= before, "read %d: its InterruptTime is %.1f ms off", i, ((double)t - (double)before) / 10000);
        CHECK(*(ULONG *)(k + 0x26C) == 10, "NtMajorVersion %lu", *(ULONG *)(k + 0x26C));
        Sleep(100);
    }
    if (p) CloseHandle(p);
}

static void test_blocked_and_other(void) { test_blocked(); test_other_process(); }
static void test_timers_and_hosts(void) { test_timers(); test_hosts(); }   /* (the hosts when the processes have started) */
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* what a part that is ended from outside has found */
    static const struct { const char *name; void (*run)(void); } part[] = {
        { "spins", test_spins }, { "pauses", test_pauses }, { "blocked", test_blocked_and_other }, { "timers", test_timers_and_hosts }, { "period", test_period }, { "idle", test_idle },
        { "waits 0", test_waits_0 }, { "waits 1", test_waits_1 }, { "unknown", test_unknown },
    };
    enum { PARTS = sizeof part / sizeof *part };
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    it_precise = (void *)GetProcAddress(kb, "QueryInterruptTimePrecise"); it_api = (void *)GetProcAddress(kb, "QueryInterruptTime");
    if (!it_precise || !it_api) { printf("FAIL: no QueryInterruptTime\n"); return 1; }
    if (argc > 2 && !strcmp(argv[1], "late")) return late(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "waits-in")) return idle(atoi(argv[2]));
    if (argc > 3 && !strcmp(argv[1], "peer")) return peer(atoi(argv[2]), atoi(argv[3]));
    if (argc > 1) {
        char name[32]; snprintf(name, sizeof name, argc > 2 ? "%s %s" : "%s", argv[1], argv[2]);
        for (int i = 0; i < PARTS; i++) if (!strcmp(name, part[i].name)) { part[i].run(); return fails; }
        return 99;
    }
    HANDLE p[PARTS]; DWORD c, t0 = GetTickCount(), t;
    for (int i = 0; i < PARTS; i++) p[i] = start(part[i].name, NULL);
    for (int i = 0; i < PARTS; i++) {
        c = 0; t = GetTickCount() - t0;   /* 30 s for all of them */
        CHECK(p[i] && WaitForSingleObject(p[i], t < 30000 ? 30000 - t : 0) == WAIT_OBJECT_0 && GetExitCodeProcess(p[i], &c) && c == 0, "the part %s %s", part[i].name, c ? "failed" : "has not ended after 30 s");
        if (p[i]) { TerminateProcess(p[i], 9); CloseHandle(p[i]); }
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("IDLE CLOCK 1440 OK\n");
    return 0;
}
