/*
 * Completion ports and pipes (wave 1440).
 *
 *  order    TITANIA_TEST_IO_PAUSE place 11 (src/iocp.cpp): a completion pauses between the program's view of it (status,
 *           event) and its packet. Whoever has seen the result finds the packet in the port, also with a look that does not
 *           wait (bug: WAIT_TIMEOUT). Win11 26100: RUN16-ANSWERS.md R, q1440.port.*.waiting_*.
 *  apc      the same for the user APC of a request (NT-1c): whoever has seen the status or the event runs the routine with
 *           SleepEx(0, TRUE) (bug: it returned 0 and the routine ran later, with an OVERLAPPED that might be gone). The routine never
 *           runs before the result is there, never twice, and not at all when its thread has ended.
 *  spin     apc without the hook: 300 receives, the status is looked at all the time
 *  closed   an overlapped WriteFile that waits when its own handle is closed goes on: the other end reads the data (bug: it
 *           ended with C000014B, the data was lost). Win11 26100: q1440.broken.write.*.overlapped.own_handle_closed.
 *  shared   a port that another process inherited or got by DuplicateHandle is one port: what is posted arrives, both ways (bug: a
 *           separate, empty one there). Win11 26100: q1440.procs.port.inherited, q1440.procs.port.duplicated.
 */
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 5000
#define QUOTA 4096

static int serial;
static void pipe_name(char *n) { sprintf(n, "\\\\.\\pipe\\tt_ports_%lu_%d", GetCurrentProcessId(), serial); }
static HANDLE server(DWORD type)
{
    char n[64]; pipe_name(n);
    HANDLE h = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, type, 1, QUOTA, QUOTA, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateNamedPipe: %lu", GetLastError());
    return h;
}
static HANDLE client(DWORD flags)
{
    char n[64]; pipe_name(n);
    HANDLE h = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, flags, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "the client: %lu", GetLastError());
    return h;
}

/* ---- order */
static HANDLE port;
static LONG (WINAPI *read_file)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
static LONG (WINAPI *lock_file)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
static LONG (WINAPI *notify)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, BOOLEAN);

/* the result was seen: the packet is there */
static void look(const char *what, void *ctx, DWORD ms)
{
    DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED *got = NULL;
    BOOL ok = GetQueuedCompletionStatus(port, &n, &key, &got, ms);
    CHECK(ok && got == ctx, "%s: a look for %lu ms: %d %lu, packet %p", what, ms, ok, GetLastError(), (void *)got);
    if (!got) GetQueuedCompletionStatus(port, &n, &key, &got, SOON);   /* the next case starts with an empty port */
}
static void to_port(HANDLE h) { CHECK(CreateIoCompletionPort(h, port, 1, 0) == port, "CreateIoCompletionPort: %lu", GetLastError()); }
static void seen(const char *what, HANDLE ev) { CHECK(WaitForSingleObject(ev, SOON) == WAIT_OBJECT_0, "%s: the event", what); ResetEvent(ev); }
static BOOL status_seen(volatile ULONG_PTR *st) { ULONGLONG t = GetTickCount64(); while (*st == 0x103) if (GetTickCount64() - t > SOON) return FALSE; return TRUE; }
/* the write that ends the read comes from another thread, which then is the one that pauses */
static DWORD WINAPI writes(void *h) { DWORD n; return WriteFile(h, "0123456789", 10, &n, NULL); }
static void other_writes(HANDLE h) { HANDLE t = CreateThread(NULL, 0, writes, h, 0, NULL); CHECK(t != NULL, "CreateThread: %lu", GetLastError()); CloseHandle(t); }
static DWORD WINAPI waiter(void *p)
{
    DWORD n; ULONG_PTR key;
    return GetQueuedCompletionStatus(port, &n, &key, p, SOON);
}
static void test_order(void)
{
    char b[4096]; DWORD n = 0, k, fl = 0; ULONG_PTR key; OVERLAPPED ov, *got = NULL; IO_STATUS_BLOCK io;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    read_file = (void *)GetProcAddress(nt, "NtReadFile"); lock_file = (void *)GetProcAddress(nt, "NtLockFile");
    notify = (void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 0) && GetLastError() == WAIT_TIMEOUT, "an empty port: %lu", GetLastError());

    /* sockets: with an event, and without one (the status is looked at) */
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    struct sockaddr_in a = { .sin_family = AF_INET }; int al = sizeof a;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !getsockname(s, (struct sockaddr *)&a, &al), "bind: %d", WSAGetLastError());
    to_port((HANDLE)s);
    for (int e = 1; e >= 0; e--) {
        WSABUF wb = { sizeof b, b };
        memset(&ov, 0, sizeof ov); ov.hEvent = e ? ev : NULL;
        CHECK(WSARecv(s, &wb, 1, &k, &fl, &ov, NULL) && WSAGetLastError() == WSA_IO_PENDING, "WSARecv: %d", WSAGetLastError());
        sendto(c, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
        if (e) seen("WSARecv", ev); else CHECK(status_seen(&ov.Internal), "WSARecv: the status");
        look(e ? "WSARecv, event" : "WSARecv, status", &ov, 0);
    }

    /* pipes */
    HANDLE p = server(0), q = client(0);
    to_port(p);
    for (int i = 0; i < 2; i++) {
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        CHECK(!ReadFile(p, b, 10, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile: %lu", GetLastError());
        other_writes(q);
        seen("ReadFile on a pipe", ev);
        look("ReadFile on a pipe", &ov, i);   /* (1 ms is over long before the packet comes) */
    }
    CHECK(read_file(p, ev, NULL, &io, &io, b, 10, NULL, NULL) == 0x103, "NtReadFile");
    other_writes(q);
    seen("NtReadFile", ev);
    look("NtReadFile", &io, 0);
    /* a thread that waits already gets it; a look beside it finds nothing and does not wait */
    got = NULL;
    HANDLE t = CreateThread(NULL, 0, waiter, &got, 0, NULL);
    Sleep(20);
    memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    CHECK(!ReadFile(p, b, 10, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile: %lu", GetLastError());
    other_writes(q);
    seen("ReadFile beside a waiting thread", ev);
    OVERLAPPED *none = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &none, 0) && GetLastError() == WAIT_TIMEOUT, "the waiting thread's packet: %lu", GetLastError());
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && got == &ov, "the waiting thread: %p", (void *)got);
    CloseHandle(t); CloseHandle(p); CloseHandle(q);

    /* a directory's changes, both calls */
    char dir[MAX_PATH], path[MAX_PATH + 8];
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "ttp", 0, path); DeleteFileA(path);
    CHECK(CreateDirectoryA(path, NULL), "CreateDirectory: %lu", GetLastError());
    strcpy(dir, path);
    for (int i = 0; i < 2; i++) {
        HANDLE d = CreateFileA(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        to_port(d);
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        if (i) CHECK(notify(d, ev, NULL, &io, &io, b, sizeof b, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE) == 0x103, "NtNotifyChangeDirectoryFile");
        else CHECK(ReadDirectoryChangesW(d, b, sizeof b, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL), "ReadDirectoryChangesW: %lu", GetLastError());
        sprintf(path, "%s\\f%d", dir, i);
        CloseHandle(CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
        seen("a directory's changes", ev);
        look(i ? "NtNotifyChangeDirectoryFile" : "ReadDirectoryChangesW", i ? (void *)&io : (void *)&ov, 0);
        CloseHandle(d);
    }
    /* a lock that is waited for */
    HANDLE f[2]; LARGE_INTEGER off = { .QuadPart = 0 }, len = { .QuadPart = 10 };
    for (int i = 0; i < 2; i++) f[i] = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    memset(&ov, 0, sizeof ov);
    CHECK(LockFileEx(f[0], LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &ov), "LockFileEx: %lu", GetLastError());
    to_port(f[1]);
    CHECK(lock_file(f[1], ev, NULL, &io, &io, &off, &len, 0, FALSE, TRUE) == 0x103, "NtLockFile");
    CHECK(UnlockFile(f[0], 0, 0, 10, 0), "UnlockFile: %lu", GetLastError());
    seen("NtLockFile", ev);
    look("NtLockFile", &io, 0);
    CloseHandle(f[0]); CloseHandle(f[1]);
    for (int i = 0; i < 2; i++) { sprintf(path, "%s\\f%d", dir, i); DeleteFileA(path); }
    CHECK(RemoveDirectoryA(dir), "RemoveDirectory: %lu", GetLastError());
    closesocket(s); closesocket(c); CloseHandle(port); CloseHandle(ev);
}

/* ---- apc */
static int apc_ran, mark_at;
static BOOL apc_saw;
static struct { volatile ULONG_PTR *status; HANDLE ev; } apc_of;
static void ran(void)
{
    apc_ran++;
    apc_saw = *apc_of.status != 0x103 && (!apc_of.ev || WaitForSingleObject(apc_of.ev, 0) == WAIT_OBJECT_0);
}
static void CALLBACK file_routine(DWORD e, DWORD n, OVERLAPPED *ov) { (void)e; (void)n; (void)ov; ran(); }
static void CALLBACK sock_routine(DWORD e, DWORD n, WSAOVERLAPPED *ov, DWORD fl) { (void)e; (void)n; (void)ov; (void)fl; ran(); }
static void NTAPI nt_routine(void *ctx, IO_STATUS_BLOCK *io, ULONG r) { (void)ctx; (void)io; (void)r; ran(); }
static void CALLBACK mark(ULONG_PTR p) { (void)p; mark_at = apc_ran; }
static void apc_begin(volatile ULONG_PTR *status, HANDLE ev) { apc_ran = 0; apc_saw = FALSE; apc_of.status = status; apc_of.ev = ev; }
/* the status, or the event if there is one, was seen: the routine is there */
static void apc_look(const char *what)
{
    if (apc_of.ev) CHECK(WaitForSingleObject(apc_of.ev, SOON) == WAIT_OBJECT_0, "%s: the event", what);
    else CHECK(status_seen(apc_of.status), "%s: the status", what);
    DWORD r = SleepEx(0, TRUE);
    CHECK(r == WAIT_IO_COMPLETION && apc_ran == 1 && apc_saw, "%s: SleepEx(0, TRUE) = %lu, the routine ran %d times, it saw the result: %d", what, r, apc_ran, apc_saw);
    if (!apc_ran) SleepEx(SOON, TRUE);   /* the next case starts without it */
    CHECK(SleepEx(0, TRUE) == 0 && apc_ran == 1, "%s: the routine ran %d times", what, apc_ran);
    if (apc_of.ev) ResetEvent(apc_of.ev);
}
static SOCKET apc_sock, apc_peer;
static struct sockaddr_in apc_addr;
static char apc_buf[4096];
static void recv_begin(OVERLAPPED *ov)
{
    static DWORD fl;
    WSABUF wb = { sizeof apc_buf, apc_buf };
    memset(ov, 0, sizeof *ov); fl = 0;
    apc_begin(&ov->Internal, NULL);
    CHECK(WSARecv(apc_sock, &wb, 1, NULL, &fl, ov, sock_routine) && WSAGetLastError() == WSA_IO_PENDING, "WSARecv: %d", WSAGetLastError());
}
static void recv_data(void) { sendto(apc_peer, "x", 1, 0, (struct sockaddr *)&apc_addr, sizeof apc_addr); }
static void recv_open(void)
{
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    int al = sizeof apc_addr;
    apc_addr.sin_family = AF_INET; apc_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    apc_sock = socket(AF_INET, SOCK_DGRAM, 0); apc_peer = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(apc_sock, (struct sockaddr *)&apc_addr, sizeof apc_addr) && !getsockname(apc_sock, (struct sockaddr *)&apc_addr, &al), "bind: %d", WSAGetLastError());
}
static DWORD WINAPI queues_mark(void *t)
{
    CHECK(status_seen(apc_of.status), "the status");
    return QueueUserAPC(mark, t, 0);
}
static OVERLAPPED gone_ov;
static DWORD WINAPI sees_and_ends(void *p) { (void)p; recv_begin(&gone_ov); recv_data(); return status_seen(&gone_ov.Internal); }
static void test_apc(void)
{
    OVERLAPPED ov; IO_STATUS_BLOCK io; DWORD code = 0;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL), me, t;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    read_file = (void *)GetProcAddress(nt, "NtReadFile"); lock_file = (void *)GetProcAddress(nt, "NtLockFile");
    notify = (void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    recv_open();
    recv_begin(&ov); recv_data(); apc_look("WSARecv");
    /* a thread that sleeps alertably is woken by another APC while the first one is not ready: it runs both, in their order */
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    mark_at = -1;
    recv_begin(&ov);
    t = CreateThread(NULL, 0, queues_mark, me, 0, NULL);
    recv_data();
    while (mark_at < 0 && SleepEx(SOON, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(mark_at == 1 && apc_ran == 1 && apc_saw, "two APCs: the first ran %d times, %d before the second, it saw the result: %d", apc_ran, mark_at, apc_saw);
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code, "QueueUserAPC");
    CloseHandle(t); CloseHandle(me);
    if (!apc_ran) SleepEx(SOON, TRUE);   /* the next case starts without it */
    /* the thread ends when it has seen the status */
    t = CreateThread(NULL, 0, sees_and_ends, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code && !apc_ran, "the status, in a thread that ends: %lu, the routine ran %d times", code, apc_ran);
    CloseHandle(t);
    recv_begin(&ov); recv_data(); apc_look("WSARecv after a thread that has ended");   /* (the routine of that thread would count) */
    closesocket(apc_sock); closesocket(apc_peer);

    /* pipes: the writing thread completes the read; with an end that another process has too, the ring's thread */
    for (int shared = 0; shared < 2; shared++) {
        serial++;
        HANDLE p = server(0), q = client(0), other = NULL;
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; char exe[MAX_PATH];
        if (shared) {
            GetModuleFileNameA(NULL, exe, sizeof exe);
            CHECK(CreateProcessA(exe, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
            CHECK(DuplicateHandle(GetCurrentProcess(), p, pi.hProcess, &other, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle: %lu", GetLastError());
        }
        memset(&ov, 0, sizeof ov); apc_begin(&ov.Internal, NULL);
        CHECK(ReadFileEx(p, apc_buf, 10, &ov, file_routine), "ReadFileEx: %lu", GetLastError());
        other_writes(q); apc_look(shared ? "ReadFileEx on a shared pipe" : "ReadFileEx on a pipe");
        io.Pointer = (void *)0x103; apc_begin((volatile ULONG_PTR *)&io.Pointer, ev);
        CHECK(read_file(p, ev, nt_routine, NULL, &io, apc_buf, 10, NULL, NULL) == 0x103, "NtReadFile");
        other_writes(q); apc_look(shared ? "NtReadFile on a shared pipe" : "NtReadFile on a pipe");
        if (shared) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CloseHandle(p); CloseHandle(q);
    }

    /* a directory's changes, both calls */
    char dir[MAX_PATH], path[MAX_PATH + 8];
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "tta", 0, path); DeleteFileA(path);
    CHECK(CreateDirectoryA(path, NULL), "CreateDirectory: %lu", GetLastError());
    strcpy(dir, path);
    for (int i = 0; i < 2; i++) {
        HANDLE d = CreateFileA(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        memset(&ov, 0, sizeof ov); ov.Internal = 0x103; io.Pointer = (void *)0x103;
        apc_begin(i ? (volatile ULONG_PTR *)&io.Pointer : &ov.Internal, i ? ev : NULL);
        if (i) CHECK(notify(d, ev, nt_routine, NULL, &io, apc_buf, sizeof apc_buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE) == 0x103, "NtNotifyChangeDirectoryFile");
        else CHECK(ReadDirectoryChangesW(d, apc_buf, sizeof apc_buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, file_routine), "ReadDirectoryChangesW: %lu", GetLastError());
        sprintf(path, "%s\\f%d", dir, i);
        CloseHandle(CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
        apc_look(i ? "NtNotifyChangeDirectoryFile" : "ReadDirectoryChangesW");
        CloseHandle(d);
    }
    /* a lock that is waited for */
    HANDLE f[2]; LARGE_INTEGER off = { .QuadPart = 0 }, len = { .QuadPart = 10 };
    for (int i = 0; i < 2; i++) f[i] = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    memset(&ov, 0, sizeof ov);
    CHECK(LockFileEx(f[0], LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &ov), "LockFileEx: %lu", GetLastError());
    io.Pointer = (void *)0x103; apc_begin((volatile ULONG_PTR *)&io.Pointer, ev);
    CHECK(lock_file(f[1], ev, nt_routine, NULL, &io, &off, &len, 0, FALSE, TRUE) == 0x103, "NtLockFile");
    CHECK(UnlockFile(f[0], 0, 0, 10, 0), "UnlockFile: %lu", GetLastError());
    apc_look("NtLockFile");
    CloseHandle(f[0]); CloseHandle(f[1]);
    for (int i = 0; i < 2; i++) { sprintf(path, "%s\\f%d", dir, i); DeleteFileA(path); }
    CHECK(RemoveDirectoryA(dir), "RemoveDirectory: %lu", GetLastError());
    CloseHandle(ev);
}
static void test_spin(void)
{
    OVERLAPPED ov; int missed = 0;
    recv_open();
    for (int i = 0; i < 300; i++) {
        recv_begin(&ov); recv_data();
        CHECK(status_seen(&ov.Internal), "WSARecv: the status");
        if (SleepEx(0, TRUE) != WAIT_IO_COMPLETION) { missed++; SleepEx(SOON, TRUE); }
        if (apc_ran != 1) { CHECK(0, "round %d: the routine ran %d times", i, apc_ran); break; }
    }
    CHECK(!missed, "WSARecv: SleepEx(0, TRUE) missed the routine %d times of 300", missed);
    closesocket(apc_sock); closesocket(apc_peer);
}

/* ---- closed */
static BYTE data[QUOTA * 2 + 100], in[sizeof data];
static struct { HANDLE h, closed, may_end; OVERLAPPED ov; } gone;
static DWORD WINAPI writes_closes_ends(void *p)
{
    (void)p;
    BOOL ok = WriteFile(gone.h, data, QUOTA * 2, NULL, &gone.ov);
    DWORD e = GetLastError();
    CloseHandle(gone.h);
    return !ok && e == ERROR_IO_PENDING && gone.ov.Internal == 0x103;
}
static DWORD WINAPI writes_closes_stays(void *p)
{
    DWORD r = writes_closes_ends(p);
    SetEvent(gone.closed);
    return r && WaitForSingleObject(gone.may_end, SOON) == WAIT_OBJECT_0;
}
static void test_closed(void)
{
    DWORD n = 0, avail = 0, code = 0; ULONG_PTR key; OVERLAPPED *got;
    for (int i = 0; i < (int)sizeof data; i++) data[i] = (BYTE)(i * 7 + i / 256);
    for (int msg = 0; msg < 2; msg++) for (int cl = 0; cl < 2; cl++) for (int read = 0; read < 2; read++) {
        const char *t = msg ? "message" : "byte", *who = cl ? "client" : "server";
        OVERLAPPED ov[2] = { { 0 } };
        serial++;
        HANDLE s = server(msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0), c = client(cl ? FILE_FLAG_OVERLAPPED : 0);
        HANDLE mine = cl ? c : s, other = cl ? s : c;
        DWORD mode = PIPE_READMODE_MESSAGE;
        if (msg && !cl) CHECK(SetNamedPipeHandleState(c, &mode, NULL, NULL), "the client's read mode: %lu", GetLastError());
        port = CreateIoCompletionPort(mine, NULL, 5, 0);
        for (int i = 0; i < 2; i++) ov[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(!WriteFile(mine, data, QUOTA * 2, NULL, &ov[0]) && GetLastError() == ERROR_IO_PENDING, "%s, %s: the write waits: %lu", t, who, GetLastError());
        CHECK(!WriteFile(mine, data + QUOTA * 2, 100, NULL, &ov[1]) && GetLastError() == ERROR_IO_PENDING, "%s, %s: the second one: %lu", t, who, GetLastError());
        CHECK(CloseHandle(mine), "%s, %s: CloseHandle: %lu", t, who, GetLastError());
        CHECK(WaitForSingleObject(ov[0].hEvent, 0) == WAIT_TIMEOUT && ov[0].Internal == 0x103 && ov[1].Internal == 0x103, "%s, %s: both still wait: %Ix, %Ix", t, who, ov[0].Internal, ov[1].Internal);
        CHECK(PeekNamedPipe(other, NULL, 0, NULL, &avail, NULL) && avail == sizeof data, "%s, %s: PeekNamedPipe: %lu, %lu bytes", t, who, GetLastError(), avail);
        if (read) {
            DWORD at = 0; OVERLAPPED ro = { 0 }; ro.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            memset(in, 0, sizeof in);
            while (at < sizeof in && (ReadFile(other, in + at, sizeof in - at, &n, cl ? &ro : NULL) || (cl && GetOverlappedResult(other, &ro, &n, FALSE))) && n) at += n;
            CHECK(at == sizeof data && !memcmp(in, data, at), "%s, %s: the other end reads it: %lu bytes, %lu", t, who, at, GetLastError());
            for (int i = 0; i < 2; i++) {
                DWORD want = i ? 100 : QUOTA * 2;
                CHECK(WaitForSingleObject(ov[i].hEvent, SOON) == WAIT_OBJECT_0 && !ov[i].Internal && ov[i].InternalHigh == want, "%s, %s: write %d has ended: %Ix, %Iu bytes", t, who, i, ov[i].Internal, ov[i].InternalHigh);
                got = NULL;
                CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, SOON) && got == &ov[i] && key == 5 && n == want, "%s, %s: its packet %d: %lu", t, who, i, GetLastError());
            }
            CHECK(!ReadFile(other, in, 1, &n, cl ? &ro : NULL) && GetLastError() == ERROR_BROKEN_PIPE, "%s, %s: then the end: %lu", t, who, GetLastError());
            CHECK(!PeekNamedPipe(other, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "%s, %s: PeekNamedPipe at the end: %lu", t, who, GetLastError());
            CloseHandle(ro.hEvent); CloseHandle(other);
        } else {
            CloseHandle(other);
            for (int i = 0; i < 2; i++) CHECK(WaitForSingleObject(ov[i].hEvent, SOON) == WAIT_OBJECT_0 && ov[i].Internal == 0xC000014B, "%s, %s: the other end closes too, write %d: %Ix", t, who, i, ov[i].Internal);
        }
        CloseHandle(port); CloseHandle(ov[0].hEvent); CloseHandle(ov[1].hEvent);
    }
    /* the thread that started it ends: so does the write */
    serial++;
    gone.h = server(0); gone.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE c = client(0), t = CreateThread(NULL, 0, writes_closes_ends, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code, "the write waits after CloseHandle");
    CHECK(WaitForSingleObject(gone.ov.hEvent, SOON) == WAIT_OBJECT_0 && gone.ov.Internal == 0xC0000120, "it ends with its thread: %Ix", gone.ov.Internal);
    CHECK(!ReadFile(c, in, 1, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "nothing is left of it: %lu", GetLastError());
    CloseHandle(t); CloseHandle(c); CloseHandle(gone.ov.hEvent);
    /* the same while a new instance has the place of the closed one (another one keeps the name): it has no client, or
     * DisconnectNamedPipe is called on it. (bug: the write stayed when its thread ended and wrote into its memory later;
     * DisconnectNamedPipe ended it, the data was lost) */
    for (int disconnect = 0; disconnect < 2; disconnect++) {
        HANDLE inst[3]; char name[64];
        serial++; pipe_name(name);
        memset(&gone.ov, 0, sizeof gone.ov);
        gone.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL); gone.closed = CreateEventA(NULL, TRUE, FALSE, NULL); gone.may_end = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 3; i++) {
            if (i == 2) {
                t = CreateThread(NULL, 0, writes_closes_stays, NULL, 0, NULL);
                CHECK(WaitForSingleObject(gone.closed, SOON) == WAIT_OBJECT_0, "the instance is closed");
            }
            inst[i] = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 3, QUOTA, QUOTA, 0, NULL);
            CHECK(inst[i] != INVALID_HANDLE_VALUE, "instance %d: %lu", i, GetLastError());
            if (!i) { gone.h = inst[0]; c = client(0); }
        }
        if (disconnect) {
            DisconnectNamedPipe(inst[2]);
            CHECK(gone.ov.Internal == 0x103, "DisconnectNamedPipe on the new instance: the write of the closed one: %Ix", gone.ov.Internal);
            CHECK(ReadFile(c, in, QUOTA * 2, &n, NULL) && n == QUOTA * 2 && !memcmp(in, data, n), "the client reads it: %lu bytes, %lu", n, GetLastError());
            CHECK(WaitForSingleObject(gone.ov.hEvent, SOON) == WAIT_OBJECT_0 && !gone.ov.Internal && gone.ov.InternalHigh == QUOTA * 2, "it has ended: %Ix, %Iu bytes", gone.ov.Internal, gone.ov.InternalHigh);
        }
        SetEvent(gone.may_end);
        CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code, "the write waits after CloseHandle");
        if (!disconnect) CHECK(WaitForSingleObject(gone.ov.hEvent, SOON) == WAIT_OBJECT_0 && gone.ov.Internal == 0xC0000120, "a new instance in its place: the write ends with its thread: %Ix", gone.ov.Internal);
        CHECK(!ReadFile(c, in, 1, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "nothing is left of it: %lu", GetLastError());
        CloseHandle(t); CloseHandle(c); CloseHandle(inst[1]); CloseHandle(inst[2]); CloseHandle(gone.ov.hEvent); CloseHandle(gone.closed); CloseHandle(gone.may_end);
    }
}

/* ---- shared ---- */
struct both { DWORD port; volatile LONG go; };
static char self[MAX_PATH], other[MAX_PATH];
static BOOL take(HANDLE port, DWORD ms, DWORD *n, ULONG_PTR *key, OVERLAPPED **ov) { *n = 0; *key = 0; *ov = NULL; return GetQueuedCompletionStatus(port, n, key, ov, ms); }
static int in_child(HANDLE map, HANDLE ready, HANDLE go)
{
    struct both *b = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *b);
    DWORD n; ULONG_PTR key; OVERLAPPED *ov;
    SetEvent(ready);
    if (WaitForSingleObject(go, SOON)) return 10;
    HANDLE port = (HANDLE)(UINT_PTR)b->port;
    if (!PostQueuedCompletionStatus(port, 77, 1440, (OVERLAPPED *)(UINT_PTR)0x12340)) return 11;
    if (!take(port, SOON, &n, &key, &ov) || n != 78 || key != 99 || ov != (OVERLAPPED *)(UINT_PTR)0x56780) return 12;   /* (posted while this one waits) */
    OVERLAPPED_ENTRY e[64]; ULONG k = 0;
    if (!PostQueuedCompletionStatus(port, 0, 100, NULL)) return 13;
    if (WaitForSingleObject(ready, SOON)) return 14;   /* 300 are there now: the first 64 for this process */
    if (!GetQueuedCompletionStatusEx(port, e, 64, &k, 0, FALSE) || k != 64) return 15;
    for (ULONG i = 0; i < k; i++) if (e[i].lpCompletionKey != 1000 + i || e[i].dwNumberOfBytesTransferred != i) return 16;
    return 0x77;   /* (the port of the other process lives on) */
}
struct waits { HANDLE port; BOOL ok; DWORD n; ULONG_PTR key; OVERLAPPED *ov; };
static DWORD WINAPI waits_before(void *p) { struct waits *w = p; w->ok = take(w->port, SOON, &w->n, &w->key, &w->ov); return 0; }
static void one_port(const char *t, const char *exe, BOOL inherit)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL), ready = CreateEventA(&sa, FALSE, FALSE, NULL), go = CreateEventA(&sa, TRUE, FALSE, NULL);
    struct both *b = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *b);
    struct waits w = { CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0) };
    HANDLE port = w.port, th = CreateThread(NULL, 0, waits_before, &w, 0, NULL), dup = NULL;   /* this thread waits while the port is still ours alone */
    char cmd[MAX_PATH + 64]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    DWORD n, code = 0; ULONG_PTR key; OVERLAPPED *ov;
    Sleep(20);
    if (inherit) { SetHandleInformation(port, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); b->port = (DWORD)(UINT_PTR)port; }
    snprintf(cmd, sizeof cmd, "\"%s\" in-child %lu %lu %lu", exe, (DWORD)(UINT_PTR)map, (DWORD)(UINT_PTR)ready, (DWORD)(UINT_PTR)go);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%s: %lu", t, GetLastError());
    CHECK(WaitForSingleObject(ready, SOON) == WAIT_OBJECT_0, "%s: the child runs", t);
    if (!inherit) { CHECK(DuplicateHandle(GetCurrentProcess(), port, pi.hProcess, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: %lu", t, GetLastError()); b->port = (DWORD)(UINT_PTR)dup; }
    SetEvent(go);
    CHECK(WaitForSingleObject(th, SOON + 1000) == WAIT_OBJECT_0 && w.ok && w.n == 77 && w.key == 1440 && w.ov == (OVERLAPPED *)(UINT_PTR)0x12340,
          "%s: what the child posts, for the thread that waited: %d, %lu, %Iu, %p", t, w.ok, w.n, w.key, w.ov);
    Sleep(20);   /* (the child waits now) */
    CHECK(PostQueuedCompletionStatus(port, 78, 99, (OVERLAPPED *)(UINT_PTR)0x56780), "%s: %lu", t, GetLastError());
    CHECK(WaitForSingleObject(port, SOON) == WAIT_OBJECT_0, "%s: a wait for the port itself: a packet is there", t);
    CHECK(take(port, 0, &n, &key, &ov) && key == 100, "%s: the child's answer: %Iu, %lu", t, key, GetLastError());
    CHECK(WaitForSingleObject(port, 0) == WAIT_TIMEOUT, "%s: the port is empty", t);
    CHECK(!take(port, 0, &n, &key, &ov) && GetLastError() == WAIT_TIMEOUT && !take(port, 20, &n, &key, &ov) && GetLastError() == WAIT_TIMEOUT, "%s: nothing more: %lu", t, GetLastError());
    for (DWORD i = 0; i < 300; i++) CHECK(PostQueuedCompletionStatus(port, i, 1000 + i, NULL), "%s: post %lu: %lu", t, i, GetLastError());
    SetEvent(ready);
    CHECK(WaitForSingleObject(pi.hProcess, SOON) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0x77, "%s: the child stopped at %lu", t, code);
    if (code != 0x77) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, SOON); }
    for (DWORD i = 64; i < 300; i++) if (!take(port, 0, &n, &key, &ov) || key != 1000 + i || n != i) { CHECK(0, "%s: packet %lu after the child's 64: %Iu, %lu", t, i, key, GetLastError()); break; }
    CHECK(!take(port, 0, &n, &key, &ov) && GetLastError() == WAIT_TIMEOUT, "%s: then none: %Iu", t, key);
    /* more than any buffer of the system holds: none is lost */
    if (inherit) {
        DWORD got = 0, bad = 0;
        for (DWORD i = 0; i < 40000; i++) if (!PostQueuedCompletionStatus(port, i, 7, NULL)) { CHECK(0, "%s: post %lu of 40000: %lu", t, i, GetLastError()); break; }
        ULONGLONG sum = 0;
        while (take(port, got < 40000 ? 1000 : 0, &n, &key, &ov)) { got++; bad += key != 7 || n != got - 1; sum += n; }
        CHECK(got == 40000 && !bad && sum == 40000ull * 39999 / 2, "%s: %lu of 40000 came, %lu not in their order", t, got, bad);
    }
    /* the last handle here is closed: the thread that waits is told */
    th = CreateThread(NULL, 0, waits_before, &w, 0, NULL);
    Sleep(20);
    CloseHandle(port);
    CHECK(WaitForSingleObject(th, 1000) == WAIT_OBJECT_0 && !w.ok, "%s: CloseHandle under a waiting thread", t);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(map); CloseHandle(ready); CloseHandle(go);
}
static void test_shared(void)
{
    one_port("inherited", self, TRUE);
    one_port("duplicated", self, FALSE);
    if (GetFileAttributesA(other) != INVALID_FILE_ATTRIBUTES) one_port("inherited, the other architecture", other, TRUE);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, self, sizeof self);
    if (!strcmp(what, "in-child")) return in_child((HANDLE)(UINT_PTR)strtoul(argv[2], NULL, 10), (HANDLE)(UINT_PTR)strtoul(argv[3], NULL, 10), (HANDLE)(UINT_PTR)strtoul(argv[4], NULL, 10));
    GetFullPathNameA(sizeof(void *) == 8 ? "..\\..\\build32\\tests\\test_ports_1440.exe" : "..\\..\\build\\tests\\test_ports_1440.exe", sizeof other, other, NULL);
    if (!strcmp(what, "order")) test_order();
    else if (!strcmp(what, "closed")) test_closed();
    else if (!strcmp(what, "apc")) test_apc();
    else if (!strcmp(what, "spin")) test_spin();
    else if (!strcmp(what, "shared")) test_shared();
    else fails = printf("which test?\n");
    printf(fails ? "PORTS 1440 FAIL (%d)\n" : "PORTS 1440 OK\n", fails);
    return fails != 0;
}
