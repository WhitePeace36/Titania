/* What CloseHandle, CancelIoEx and the end of a thread promise about asynchronous I/O that completes at that very
 * moment: nothing of it is written afterwards, and a closed file is closed (share mode, delete on close, byte-range
 * locks), whichever completer still holds the object.
 * argv: loops [ring]   8 threads, no hook: LockFileEx and ReadDirectoryChangesW completions, then CloseHandle; a waiting
 *                      LockFileEx at the moment of the last CloseHandle
 *       rings [ring]   reads from the page cache start one io_uring thread, reads through the ring several
 *       paused [ring]  TITANIA_TEST_IO_PAUSE=20,20 (test hook): each completer pauses 20 ms before it publishes a completion
 *                      and before it lets go of the object; TITANIA_IO_URING=0: a thread per request
 *       held ring      TITANIA_TEST_IO_PAUSE=200,200: longer than the limit for pipe requests
 *       late ring      TITANIA_TEST_IO_PAUSE=0,0,100: a request pauses before it is waited for, the last CloseHandle
 *                      before it releases the locks: LockFileEx after the close, a thread suspended while it issues
 * ring: TITANIA_IO_URING=always, file requests go through the ring (a program does not see TITANIA_* variables) */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define THREADS 8
#define PENDING ((ULONG_PTR)0x103)

static volatile LONG g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { \
    if (InterlockedIncrement(&g_fail) <= 32) fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
} } while (0)

static char g_dir[MAX_PATH], g_name[MAX_PATH + 16];
static ULONG_PTR status_of(const OVERLAPPED *ov) { return *(volatile const ULONG_PTR *)&ov->Internal; }

static void run_threads(LPTHREAD_START_ROUTINE fn, const char *what)
{
    HANDLE t[THREADS];
    for (int i = 0; i < THREADS; i++) t[i] = CreateThread(NULL, 0, fn, (void *)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(THREADS, t, TRUE, 60000) == WAIT_OBJECT_0, "%s: threads", what);
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
}

/* ---- loops ---- */
static volatile LONG g_shared, g_locked, g_dir_busy, g_rounds;

/* a waiting LockFileEx is granted, its handle closes: the file is closed and unlocked */
static DWORD WINAPI lock_thread(LPVOID param)
{
    char p[MAX_PATH + 16];
    snprintf(p, sizeof p, "%slock%d", g_dir, (int)(intptr_t)param);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 250; i++) {
        HANDLE f1 = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL);
        HANDLE f2 = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(f1 != INVALID_HANDLE_VALUE && f2 != INVALID_HANDLE_VALUE, "lock: open");
        OVERLAPPED z, o;
        memset(&z, 0, sizeof z); memset(&o, 0, sizeof o); o.hEvent = ev;
        CHECK(LockFileEx(f1, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &z), "lock: first");
        CHECK(!LockFileEx(f2, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &o) && GetLastError() == ERROR_IO_PENDING, "lock: second waits");
        CHECK(UnlockFileEx(f1, 0, 16, 0, &z), "lock: unlock");
        CloseHandle(f1);
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0 && !status_of(&o), "lock: granted");
        CloseHandle(f2);
        HANDLE f3 = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        InterlockedIncrement(&g_rounds);
        if (f3 == INVALID_HANDLE_VALUE) {
            CHECK(GetLastError() == ERROR_SHARING_VIOLATION, "lock: reopen");
            InterlockedIncrement(&g_shared);
            Sleep(2);
        } else {
            if (!LockFile(f3, 0, 0, 16, 0)) InterlockedIncrement(&g_locked);
            CloseHandle(f3);
        }
    }
    CloseHandle(ev);
    DeleteFileA(p);
    return 0;
}

/* a directory change is reported, the directory's handle (no FILE_SHARE_DELETE) closes: the directory can go */
static DWORD WINAPI dir_thread(LPVOID param)
{
    char p[MAX_PATH + 16], q[MAX_PATH + 24];
    snprintf(p, sizeof p, "%sdir%d", g_dir, (int)(intptr_t)param);
    snprintf(q, sizeof q, "%s\\x", p);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD *buf = (DWORD *)calloc(256, 4);
    for (int i = 0; i < 200; i++) {
        CHECK(CreateDirectoryA(p, NULL), "dir: create");
        HANDLE d = CreateFileA(p, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        OVERLAPPED o;
        memset(&o, 0, sizeof o); o.hEvent = ev;
        CHECK(d != INVALID_HANDLE_VALUE && ReadDirectoryChangesW(d, buf, 1024, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &o, NULL), "dir: watch");
        CloseHandle(CreateFileA(q, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL));
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "dir: change");
        CloseHandle(d);
        if (!RemoveDirectoryA(p)) {
            CHECK(GetLastError() == ERROR_SHARING_VIOLATION, "dir: remove");
            InterlockedIncrement(&g_dir_busy);
            Sleep(2);
            RemoveDirectoryA(p);
        }
    }
    free(buf);
    CloseHandle(ev);
    return 0;
}

/* keep's lock is released and taken again: nobody else has the range */
static BOOL relock(HANDLE keep, const char *what, int round)
{
    CHECK(UnlockFile(keep, 0, 0, 16, 0), "%s: unlock, round %d", what, round);
    ULONGLONG t0 = GetTickCount64();
    while (!LockFile(keep, 0, 0, 16, 0)) {
        if (GetTickCount64() - t0 > 500) { CHECK(0, "%s: round %d: the range stays locked after the handle was closed", what, round); return FALSE; }
        Sleep(1);
    }
    return TRUE;
}
typedef struct { HANDLE h, ready, done, go; OVERLAPPED ov; char *buf; BOOL r; DWORD err; } Late;
static void lock_now(Late *s)
{
    s->r = LockFileEx(s->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &s->ov);
    s->err = s->r ? 0 : GetLastError();
}

/* LockFileEx on a range that is locked through another handle, while its own handle closes: it ends, and never gets the lock */
#define LATE_ROUNDS 2000
static Late g_late;
static volatile LONG g_go, g_done;
static void spin_until(volatile LONG *v, LONG want)
{
    for (int n = 1; *v < want; n++) if (n % 256) YieldProcessor(); else SwitchToThread();
}
static DWORD WINAPI late_thread(LPVOID param)
{
    (void)param;
    for (LONG i = 1; ; i++) {
        spin_until(&g_go, i);
        if (g_go > LATE_ROUNDS) return 0;
        lock_now(&g_late);
        InterlockedExchange(&g_done, i);
    }
}
static HANDLE open_lock_file(DWORD flags)
{
    HANDLE h = CreateFileA(g_name, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, flags, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "late lock: open");
    return h;
}
static void test_lock_races_close(void)
{
    HANDLE keep = open_lock_file(0), t = CreateThread(NULL, 0, late_thread, NULL, 0, NULL);
    int granted = 0, pending = 0;
    CHECK(LockFile(keep, 0, 0, 16, 0), "late lock: the first");
    for (LONG i = 1; i <= LATE_ROUNDS; i++) {
        memset(&g_late, 0, sizeof g_late);
        g_late.h = open_lock_file(FILE_FLAG_OVERLAPPED);
        InterlockedExchange(&g_go, i);
        for (volatile int s = 0; s < i * 37 % 3000; s++) {}
        CloseHandle(g_late.h);
        spin_until(&g_done, i);
        if (g_late.r) granted++;
        if (status_of(&g_late.ov) == PENDING) pending++;
        if (!relock(keep, "late lock", (int)i)) break;
    }
    CHECK(!granted, "late lock: %d times granted", granted);
    CHECK(!pending, "late lock: %d times still pending after CloseHandle", pending);
    InterlockedExchange(&g_go, LATE_ROUNDS + 1);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "late lock: thread");
    CloseHandle(t);
    CloseHandle(keep);
    DeleteFileA(g_name);
}

static void test_loops(void)
{
    run_threads(lock_thread, "lock");
    CHECK(!g_shared, "lock: %ld of %ld files were still open after CloseHandle", (long)g_shared, (long)g_rounds);
    CHECK(!g_locked, "lock: %ld of %ld files were still locked after CloseHandle", (long)g_locked, (long)g_rounds);
    run_threads(dir_thread, "dir");
    CHECK(!g_dir_busy, "dir: %ld directories were still open after CloseHandle", (long)g_dir_busy);
    test_lock_races_close();
}

/* ---- rings ---- */
static HANDLE g_file;
static DWORD WINAPI read_thread(LPVOID param)
{
    char *b = (char *)calloc(1, 4096);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    (void)param;
    for (int i = 0; i < 20; i++) {
        OVERLAPPED o;
        DWORD n = 0;
        memset(&o, 0, sizeof o); o.hEvent = ev;
        CHECK(ReadFile(g_file, b, 4096, NULL, &o) || GetLastError() == ERROR_IO_PENDING, "rings: read");
        CHECK(GetOverlappedResult(g_file, &o, &n, TRUE) && n == 4096, "rings: result");
    }
    CloseHandle(ev);
    free(b);
    return 0;
}

/* the threads of this process with that name (Z: is the host's root) */
static int host_threads(const char *name)
{
    WIN32_FIND_DATAA d;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &d);
    int n = 0, all = 0;
    CHECK(f != INVALID_HANDLE_VALUE, "rings: the thread list");
    if (f == INVALID_HANDLE_VALUE) return -1;
    do {
        char p[MAX_PATH + 48], comm[32] = "";
        DWORD got = 0;
        if (d.cFileName[0] < '0' || d.cFileName[0] > '9') continue;
        snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%s\\comm", d.cFileName);
        HANDLE c = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (c == INVALID_HANDLE_VALUE) continue;   /* it ended meanwhile */
        all++;
        if (ReadFile(c, comm, sizeof comm - 1, &got, NULL) && !strncmp(comm, name, strlen(name))) n++;
        CloseHandle(c);
    } while (FindNextFileA(f, &d));
    FindClose(f);
    CHECK(all > 0, "rings: no thread found");
    return n;
}

static void test_rings(int always)
{
    char p[MAX_PATH + 16];
    static char z[65536];
    DWORD n = 0;
    snprintf(p, sizeof p, "%scached", g_dir);
    HANDLE w = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(w, z, sizeof z, &n, NULL) && n == sizeof z, "rings: write");
    CloseHandle(w);
    g_file = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    run_threads(read_thread, "rings");
    int t = host_threads("tt-io_uring");
    if (always) CHECK(t > 1, "rings: %d io_uring threads for reads through the ring from 8 threads", t);
    else CHECK(t == 1, "rings: %d io_uring threads for reads from the page cache", t);
    CloseHandle(g_file);
}

/* ---- paused / held ---- */
typedef struct { int file; HANDLE h, ready, go; OVERLAPPED ov; char *buf; DWORD delay; } Issue;

/* a request that completes within a moment: an overlapped write, or a listen whose client comes at once */
static DWORD WINAPI client_thread(LPVOID param)
{
    HANDLE c = CreateFileA((const char *)param, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "client");
    return (DWORD)(ULONG_PTR)c;
}
static char g_pipe[64];
static HANDLE open_target(int file)
{
    HANDLE h = file ? CreateFileA(g_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL)
                    : CreateNamedPipeA(g_pipe, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open the %s", file ? "file" : "pipe");
    return h;
}
static HANDLE start(int file, HANDLE h, OVERLAPPED *ov, char *buf)
{
    if (file) {
        CHECK(WriteFile(h, buf, 4096, NULL, ov) || GetLastError() == ERROR_IO_PENDING, "write");
        return NULL;
    }
    CHECK(!ConnectNamedPipe(h, ov) && GetLastError() == ERROR_IO_PENDING, "listen");
    return CreateThread(NULL, 0, client_thread, g_pipe, 0, NULL);
}
static void finish_client(HANDLE t)
{
    DWORD c = 0;
    if (!t) return;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &c), "client thread");
    CloseHandle(t);
    CloseHandle((HANDLE)(ULONG_PTR)c);
}

/* CancelIoEx finds nothing to cancel: the request is complete, not about to be */
static void test_cancel(int file, int rounds, int ring)
{
    char *buf = (char *)calloc(1, 4096);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    int late = 0;
    for (int i = 0; i < rounds; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        HANDLE h = open_target(file), t = start(file, h, &ov, buf);
        if (t) WaitForSingleObject(t, 10000);
        Sleep(1 + (DWORD)i % 12);   /* the completer pauses for 20 ms */
        if (!CancelIoEx(h, &ov) && GetLastError() == ERROR_NOT_FOUND) {
            late++;
            CHECK(status_of(&ov) != PENDING, "cancel: file=%d round %d: ERROR_NOT_FOUND, but still pending", file, i);
        }
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "cancel: the event");
        finish_client(t);
        CloseHandle(h);
    }
    if (ring || !file) CHECK(late > 0, "cancel: file=%d: no CancelIoEx came too late", file);
    CloseHandle(ev);
    free(buf);
}

/* the issuing thread ends: its request has ended, the OVERLAPPED may have been on its stack */
static HANDLE g_client;
static DWORD WINAPI issue_thread(LPVOID param)
{
    Issue *s = (Issue *)param;
    g_client = start(s->file, s->h, &s->ov, s->buf);
    if (g_client) WaitForSingleObject(g_client, 10000);
    Sleep(s->delay);
    return 0;
}
static void test_thread_exit(int file, int rounds)
{
    char *buf = (char *)calloc(1, 4096);
    static Issue s;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < rounds; i++) {
        memset(&s, 0, sizeof s);
        s.file = file; s.buf = buf; s.delay = 1 + (DWORD)i % 12; s.ov.hEvent = ev;
        ResetEvent(ev);
        s.h = open_target(file);
        HANDLE t = CreateThread(NULL, 0, issue_thread, &s, 0, NULL);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "exit: thread");
        CHECK(status_of(&s.ov) != PENDING, "exit: file=%d round %d: still pending after its thread ended", file, i);
        CloseHandle(t);
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "exit: the event");
        finish_client(g_client);
        CloseHandle(s.h);
    }
    CloseHandle(ev);
    free(buf);
}

/* CloseHandle on a file whose request completes now (wait: whose completion was seen): the request has ended, the file is closed */
static void test_close(int rounds, int wait)
{
    char *buf = (char *)calloc(1, 4096);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < rounds; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        HANDLE h = open_target(1);
        start(1, h, &ov, buf);
        if (wait) CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "close: the event");
        else Sleep(1 + (DWORD)i % 12);
        CloseHandle(h);
        CHECK(status_of(&ov) != PENDING, "close: wait=%d round %d: still pending after CloseHandle", wait, i);
        CHECK(GetFileAttributesA(g_name) == INVALID_FILE_ATTRIBUTES, "close: wait=%d round %d: the file still exists", wait, i);
        h = CreateFileA(g_name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "close: wait=%d round %d: open it again", wait, i);
        CloseHandle(h);
    }
    CloseHandle(ev);
    free(buf);
}

/* ---- late ---- */
static DWORD WINAPI late_lock_thread(LPVOID param)
{
    Late *s = (Late *)param;
    SetEvent(s->ready);
    lock_now(s);
    SetEvent(s->done);
    WaitForSingleObject(s->go, 20000);   /* the end of the thread would end its request */
    return 0;
}
static DWORD WINAPI late_write_thread(LPVOID param)
{
    Late *s = (Late *)param;
    SetEvent(s->ready);
    s->r = WriteFile(s->h, s->buf, 4096, NULL, &s->ov);
    s->err = s->r ? 0 : GetLastError();
    return 0;
}
static DWORD WINAPI close_thread(LPVOID param) { CloseHandle((HANDLE)param); return 0; }

/* the handle closes while LockFileEx is under way (100 ms), and the locks are released after its wait began */
static void test_late_lock(DWORD flags)
{
    static Late s;
    int late = 0;
    HANDLE keep = open_lock_file(0);
    CHECK(LockFile(keep, 0, 0, 16, 0), "late: the first lock");
    for (int i = 0; i < 3; i++) {
        memset(&s, 0, sizeof s);
        s.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        s.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        s.go = CreateEventW(NULL, FALSE, FALSE, NULL);
        s.h = open_lock_file(flags);
        HANDLE t = CreateThread(NULL, 0, late_lock_thread, &s, 0, NULL);
        CHECK(WaitForSingleObject(s.ready, 10000) == WAIT_OBJECT_0, "late: ready");
        Sleep(30);
        CloseHandle(s.h);
        CHECK(WaitForSingleObject(s.done, 3000) == WAIT_OBJECT_0, "late: flags %lx, round %d: LockFileEx still waits after CloseHandle", (unsigned long)flags, i);
        CHECK(status_of(&s.ov) != PENDING, "late: flags %lx, round %d: the lock is still pending after CloseHandle", (unsigned long)flags, i);
        BOOL ok = relock(keep, "late", i);
        CHECK(WaitForSingleObject(s.done, 10000) == WAIT_OBJECT_0 && !s.r, "late: flags %lx, round %d: granted", (unsigned long)flags, i);
        if (s.err != ERROR_INVALID_HANDLE) late++;
        SetEvent(s.go);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "late: thread");
        CloseHandle(t);
        CloseHandle(s.ready); CloseHandle(s.done); CloseHandle(s.go);
        if (!ok) break;
    }
    CHECK(late > 0, "late: every handle was closed before LockFileEx used it");
    CloseHandle(keep);
    DeleteFileA(g_name);
}

/* a thread is suspended while it hands a request to io_uring: CloseHandle in another thread does not wait for it */
static void test_suspended_issuer(void)
{
    static Late s;
    for (int i = 0; i < 3; i++) {
        memset(&s, 0, sizeof s);
        s.buf = (char *)calloc(1, 4096);
        s.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        s.h = open_target(1);
        HANDLE t = CreateThread(NULL, 0, late_write_thread, &s, 0, NULL);
        CHECK(WaitForSingleObject(s.ready, 10000) == WAIT_OBJECT_0, "suspended: ready");
        Sleep(30);
        CHECK(SuspendThread(t) == 0, "suspended: SuspendThread");
        HANDLE c = CreateThread(NULL, 0, close_thread, s.h, 0, NULL);
        BOOL closed = WaitForSingleObject(c, 5000) == WAIT_OBJECT_0;
        CHECK(closed, "suspended: round %d: CloseHandle waits for a request that its suspended thread has not issued", i);
        CHECK(ResumeThread(t) == 1, "suspended: ResumeThread");
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && WaitForSingleObject(c, 10000) == WAIT_OBJECT_0, "suspended: threads");
        CHECK(status_of(&s.ov) != PENDING, "suspended: round %d: still pending after CloseHandle", i);
        CloseHandle(t); CloseHandle(c); CloseHandle(s.ready);
        free(s.buf);
        if (!closed) break;
    }
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "loops";
    CHECK(GetTempPathA(sizeof g_dir - 16, g_dir) != 0, "GetTempPath");
    snprintf(g_dir + strlen(g_dir), 16, "td%lu_", (unsigned long)GetCurrentProcessId());
    snprintf(g_name, sizeof g_name, "%sfile", g_dir);
    snprintf(g_pipe, sizeof g_pipe, "\\\\.\\pipe\\teardown%lu", (unsigned long)GetCurrentProcessId());
    int always = argc > 2 && !strcmp(argv[2], "ring");
    if (!strcmp(mode, "loops")) test_loops();
    else if (!strcmp(mode, "rings")) test_rings(always);
    else if (!strcmp(mode, "paused")) {
        for (int file = 0; file < 2; file++) { test_cancel(file, 12, always); test_thread_exit(file, 12); }
        test_close(8, 0); test_close(8, 1);
    } else if (!strcmp(mode, "held")) { test_thread_exit(1, 1); test_close(1, 0); test_close(1, 1); }
    else if (!strcmp(mode, "late")) { test_late_lock(FILE_FLAG_OVERLAPPED); test_late_lock(0); test_suspended_issuer(); }
    else CHECK(0, "mode %s", mode);
    if (g_fail) { fprintf(stderr, "TEST_IO_TEARDOWN_1440 FAILED (%ld errors)\n", (long)g_fail); return 1; }
    printf("TEST_IO_TEARDOWN_1440 OK\n");
    return 0;
}
