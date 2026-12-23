/* LockFileEx and NtLockFile while another process holds the range (src/file_lock.cpp): the waiter sleeps in the kernel until
 * the holder unlocks, closes, ends or is killed (bug: it looked 200 times a second), of either bitness; cancelling, closing the
 * handle and ending the thread end the wait at once and leave no lock behind.
 * lockwait.exe [OTHER-ARCHITECTURE'S lockwait.exe | poll]; poll: under tests/no_lock_wait.py, where the kernel refuses to wait
 * and the runtime has to look every 5 ms */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, poll;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", GetLastError()); fails++; } } while (0)
#define SOON 5000   /* ms: far above what a loaded machine needs */

static char path[MAX_PATH];
static HANDLE open_file(DWORD flags)
{
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, flags, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile");
    return h;
}
static BOOL lock(HANDLE h, DWORD off, DWORD len, DWORD flags)
{
    OVERLAPPED ov = {0}; ov.Offset = off;
    return LockFileEx(h, flags, 0, len, 0, &ov);
}
#define EXCL LOCKFILE_EXCLUSIVE_LOCK
#define NOW LOCKFILE_FAIL_IMMEDIATELY

/* ---- the holder: another process that locks and lets go as told */
enum { UNLOCK, CLOSE, EXITS, KILLED, NHOW };
static const char *const hows[] = { "unlocks", "closes the handle", "exits", "is killed" };
enum { LOCK = 100 };
typedef struct { DWORD cmd, off, len, flags, ok; } order;
typedef struct { HANDLE proc, done, go, map; order *o; } holder;
static int hold(char **a)   /* FILE ID */
{
    char n[64];
    strcpy(path, a[0]);
    snprintf(n, sizeof n, "lockwait_done_%s", a[1]); HANDLE done = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    snprintf(n, sizeof n, "lockwait_go_%s", a[1]); HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, n);
    snprintf(n, sizeof n, "lockwait_map_%s", a[1]); HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, n);
    order *o = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    if (!done || !go || !o) return 3;
    for (HANDLE h = NULL;;) {
        SetEvent(done);
        if (WaitForSingleObject(go, 60000) != WAIT_OBJECT_0) return 4;
        if (o->cmd == LOCK) { if (!h) h = open_file(0); o->ok = lock(h, o->off, o->len, o->flags | NOW); }
        if (o->cmd == UNLOCK) o->ok = UnlockFile(h, o->off, 0, o->len, 0);
        if (o->cmd == CLOSE) { o->ok = CloseHandle(h); h = NULL; }
        if (o->cmd == EXITS) return 0;
    }
}
static BOOL tell(holder *r, DWORD cmd, DWORD off, DWORD len, DWORD flags)
{
    HANDLE w[2] = { r->done, r->proc };
    *r->o = (order){ cmd, off, len, flags, FALSE };
    SetEvent(r->go);
    if (cmd == EXITS) return TRUE;
    CHECK(WaitForMultipleObjects(2, w, FALSE, 60000) == WAIT_OBJECT_0, "the holder answers");
    return r->o->ok;
}
static holder start_holder(const char *exe)
{
    static int id;
    holder r;
    char n[64], cmd[3 * MAX_PATH];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = {0};
    int me = (int)GetCurrentProcessId() * 100 + id++;
    snprintf(n, sizeof n, "lockwait_done_%d", me); r.done = CreateEventA(NULL, FALSE, FALSE, n);
    snprintf(n, sizeof n, "lockwait_go_%d", me); r.go = CreateEventA(NULL, FALSE, FALSE, n);
    snprintf(n, sizeof n, "lockwait_map_%d", me); r.map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n);
    r.o = MapViewOfFile(r.map, FILE_MAP_WRITE, 0, 0, 0);
    snprintf(cmd, sizeof cmd, "\"%s\" hold \"%s\" %d", exe, path, me);
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess(%s)", exe);
    CloseHandle(pi.hThread);
    r.proc = pi.hProcess;
    HANDLE w[2] = { r.done, r.proc };
    CHECK(WaitForMultipleObjects(2, w, FALSE, 60000) == WAIT_OBJECT_0, "the holder is ready");
    return r;
}
static void end_holder(holder *r)
{
    TerminateProcess(r->proc, 7); WaitForSingleObject(r->proc, 60000);
    UnmapViewOfFile(r->o); CloseHandle(r->map); CloseHandle(r->proc); CloseHandle(r->done); CloseHandle(r->go);
}

/* how often this process's threads went to sleep so far, without those of the last call with remember (the runtime has some that
 * tick); -1: /proc is not there */
static int old_tids[256], nold;
static long switches(int remember)
{
    long sum = 0;
    if (remember) nold = 0;
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return -1;
    do {
        char p[MAX_PATH + 40], buf[4096]; DWORD n = 0;
        if (fd.cFileName[0] == '.') continue;
        int tid = atoi(fd.cFileName), known = 0;
        if (remember) { if (nold < 256) old_tids[nold++] = tid; continue; }
        for (int i = 0; i < nold; i++) known |= old_tids[i] == tid;
        if (known) continue;
        snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%s\\status", fd.cFileName);
        HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        ReadFile(h, buf, sizeof buf - 1, &n, NULL); buf[n] = 0;
        CloseHandle(h);
        char *v = strstr(buf, "\nvoluntary_ctxt_switches:");
        if (v) sum += atol(v + 25);
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    return sum;
}

/* ---- the waiter: a thread in a synchronous LockFileEx, or a request on an overlapped handle */
typedef struct { HANDLE h; DWORD off, len, flags; HANDLE thread; volatile LONG entered; BOOL ok; DWORD err; OVERLAPPED ov; int async; } waiter;
static DWORD WINAPI wait_thread(void *p)
{
    waiter *w = p;
    InterlockedExchange(&w->entered, 1);
    w->ov.Offset = w->off;
    w->ok = LockFileEx(w->h, w->flags, 0, w->len, 0, &w->ov);
    w->err = w->ok ? 0 : GetLastError();
    return 0;
}
static void start_wait(waiter *w, int async, DWORD off, DWORD len, DWORD flags)
{
    memset(w, 0, sizeof *w);
    w->async = async; w->off = off; w->len = len; w->flags = flags;
    w->h = open_file(async ? FILE_FLAG_OVERLAPPED : 0);
    if (async) {
        w->ov.Offset = off; w->ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        w->ok = LockFileEx(w->h, flags, 0, len, 0, &w->ov);
        CHECK(!w->ok && GetLastError() == ERROR_IO_PENDING, "LockFileEx on an overlapped handle pends");
        w->thread = w->ov.hEvent;
    } else {
        w->thread = CreateThread(NULL, 0, wait_thread, w, 0, NULL);
        while (!w->entered) Sleep(1);
    }
    CHECK(WaitForSingleObject(w->thread, 30) == WAIT_TIMEOUT, "the request waits");
}
static BOOL ended(waiter *w)   /* true: with the lock; else its error in w->err */
{
    DWORD n;
    if (WaitForSingleObject(w->thread, SOON) != WAIT_OBJECT_0) { CHECK(0, "the wait ends"); w->err = 0; return FALSE; }
    if (w->async) { w->ok = GetOverlappedResult(w->h, &w->ov, &n, FALSE); w->err = w->ok ? 0 : GetLastError(); }
    return w->ok;
}
static void end_wait(waiter *w) { CloseHandle(w->thread); if (w->h) CloseHandle(w->h); }
/* nobody holds [0, 100) any more */
static void check_free(const char *what)
{
    HANDLE h = open_file(0);
    CHECK(lock(h, 0, 100, EXCL | NOW), "%s: no lock is left", what);
    CloseHandle(h);
}

static void test_wake(const char *exe, int other)
{
    holder o = start_holder(exe);
    for (int i = 0; i < 6; i++) {
        static const struct { int how, async; } k[6] = { { UNLOCK, 0 }, { UNLOCK, 1 }, { CLOSE, 0 }, { CLOSE, 1 }, { EXITS, 0 }, { KILLED, 1 } };
        int how = k[i].how, async = k[i].async ^ other;
        DWORD flags = (how ^ async) & 1 ? EXCL : 0;
        if (i == 5) o = start_holder(exe);
        CHECK(tell(&o, LOCK, 10, 50, EXCL), "the holder locks");
        switches(1);
        waiter w; start_wait(&w, async, 0, 100, flags);
        if (how == 0) {
            long a = switches(0); Sleep(300); long b = switches(0);
            CHECK(a > 0 && (b - a <= 12) == !poll, "a waiting LockFileEx (async %d) %s: %ld wake-ups in 300 ms", async, poll ? "looks again and again" : "sleeps", b - a);
            printf("async %d: %ld wake-ups in 300 ms\n", async, b - a);
        }
        LARGE_INTEGER t0, t1, hz; QueryPerformanceFrequency(&hz); QueryPerformanceCounter(&t0);
        if (how == KILLED) TerminateProcess(o.proc, 7); else tell(&o, how, 10, 50, 0);
        CHECK(ended(&w), "the holder %s: the waiter (async %d, flags %lu) has the lock, error %lu", hows[how], async, flags, w.err);
        QueryPerformanceCounter(&t1);
        printf("holder %s: %.2f ms\n", hows[how], (t1.QuadPart - t0.QuadPart) * 1e3 / hz.QuadPart);
        HANDLE h = open_file(0);
        CHECK(!lock(h, 20, 1, EXCL | NOW) && GetLastError() == ERROR_LOCK_VIOLATION, "the lock is held");
        CHECK(lock(h, 20, 1, NOW) == !flags, "the lock is of the right kind");
        CloseHandle(h);
        end_wait(&w);
        if (how >= EXITS) end_holder(&o);
        check_free(hows[how]);
    }
}
/* the wait ends, the holder lets go later: nobody has the lock then. Win11 26100 (sweep116_win26100_x64.tsv
 * q1440.broken.LockFileEx.CancelIoEx, .CancelSynchronousIo): 0/995, the range is free afterwards. CloseHandle of a synchronous
 * handle waits there until the call has ended (.own_handle_closed), so another thread closes it here; of an overlapped one
 * it ends the request. */
static DWORD WINAPI close_thread(void *p) { return CloseHandle(p); }
static void test_abandon(const char *exe)
{
    enum { CANCELIOEX, CANCELSYNC, CLOSEHANDLE, TERMINATE, N };
    holder o = start_holder(exe);
    static const char *const names[] = { "CancelIoEx", "CancelSynchronousIo", "CloseHandle", "TerminateThread" };
    for (int what = 0; what < N; what++) for (int async = 0; async < 2; async++) for (int local = 0; local < 2; local++) {
        if (async && (what == CANCELSYNC || what == TERMINATE)) continue;
        DWORD flags = (what + async + local) & 1 ? EXCL : 0;
        HANDLE lh = NULL;
        if (local) { lh = open_file(0); CHECK(lock(lh, 10, 50, EXCL | NOW), "LockFileEx"); }
        else CHECK(tell(&o, LOCK, 10, 50, EXCL), "the holder locks");
        waiter w; start_wait(&w, async, 0, 100, flags);
        HANDLE h = w.h, closer = NULL;
        SetLastError(0);
        if (what == CANCELIOEX) CHECK(CancelIoEx(h, async ? &w.ov : NULL), "CancelIoEx");
        if (what == CANCELSYNC) CHECK(CancelSynchronousIo(w.thread), "CancelSynchronousIo");
        if (what == CLOSEHANDLE) { w.h = NULL; if (async) CHECK(CloseHandle(h), "CloseHandle"); else closer = CreateThread(NULL, 0, close_thread, h, 0, NULL); }
        if (what == TERMINATE) CHECK(TerminateThread(w.thread, 5), "TerminateThread");
        if (what == CLOSEHANDLE && async) CHECK(WaitForSingleObject(w.thread, SOON) == WAIT_OBJECT_0 && w.ov.Internal == 0xC000007E, "CloseHandle: STATUS_RANGE_NOT_LOCKED (sweep120_win26100_{x64,x86}.tsv 26-29) %#Ix", w.ov.Internal);
        else if (closer) Sleep(20);
        else if (what == TERMINATE) CHECK(WaitForSingleObject(w.thread, SOON) == WAIT_OBJECT_0, "TerminateThread");
        else CHECK(!ended(&w) && w.err == ERROR_OPERATION_ABORTED, "%s (async %d, local %d): ERROR_OPERATION_ABORTED %lu", names[what], async, local, w.err);
        if (local) CHECK(UnlockFile(lh, 10, 0, 50, 0), "UnlockFile");
        else CHECK(tell(&o, UNLOCK, 10, 50, 0), "the holder unlocks");
        if (closer) {
            CHECK(WaitForSingleObject(w.thread, SOON) == WAIT_OBJECT_0 && WaitForSingleObject(closer, SOON) == WAIT_OBJECT_0, "the call and CloseHandle end");
            CloseHandle(closer);
        }
        check_free(names[what]);
        end_wait(&w);
        if (local) CloseHandle(lh);
    }
    end_holder(&o);
}
/* a handle's own exclusive lock does not keep its shared request waiting, taken before or while that waits */
static void test_own(const char *exe)
{
    holder o = start_holder(exe);
    for (int late = 0; late < 2; late++) {
        CHECK(tell(&o, LOCK, 0, 10, EXCL), "the holder locks");
        waiter w; memset(&w, 0, sizeof w);
        w.async = 1; w.h = open_file(FILE_FLAG_OVERLAPPED); w.ov.hEvent = w.thread = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!late) CHECK(lock(w.h, 10, 10, EXCL | NOW), "the handle's exclusive lock");
        CHECK(!LockFileEx(w.h, 0, 0, 20, 0, &w.ov) && GetLastError() == ERROR_IO_PENDING, "the shared request pends");
        Sleep(20);
        if (late) CHECK(lock(w.h, 10, 10, EXCL | NOW), "the handle's exclusive lock");
        Sleep(20);
        CHECK(tell(&o, UNLOCK, 0, 10, 0), "the holder unlocks");
        CHECK(ended(&w), "the shared request beside the handle's own exclusive lock (late %d): %lu", late, w.err);
        CHECK(!tell(&o, LOCK, 10, 10, 0) && tell(&o, LOCK, 0, 10, 0) && tell(&o, UNLOCK, 0, 10, 0), "for another process its exclusive part is exclusive, the rest shared");
        end_wait(&w);
    }
    /* the own lock 0 to 50 us after the request, while that prepares its wait (bug: 5 of 16 slept on the own lock) */
    int hung = 0;
    LARGE_INTEGER t0, t1, hz; QueryPerformanceFrequency(&hz);
    for (int i = 0; i < 204; i++) {
        CHECK(tell(&o, LOCK, 0, 10, EXCL), "the holder locks");
        waiter w; memset(&w, 0, sizeof w);
        w.async = 1; w.h = open_file(FILE_FLAG_OVERLAPPED); w.ov.hEvent = w.thread = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(!LockFileEx(w.h, 0, 0, 20, 0, &w.ov) && GetLastError() == ERROR_IO_PENDING, "the shared request pends");
        QueryPerformanceCounter(&t0);
        do QueryPerformanceCounter(&t1); while ((t1.QuadPart - t0.QuadPart) * 1000000 < i % 51 * hz.QuadPart);
        CHECK(lock(w.h, 10, 10, EXCL | NOW), "the handle's exclusive lock");
        CHECK(tell(&o, UNLOCK, 0, 10, 0), "the holder unlocks");
        if (hung < 3 && !ended(&w)) { hung++; printf("own lock %d us after the request: it hangs\n", i % 51); }
        end_wait(&w);
        if (hung == 3) break;   /* (enough: each takes SOON) */
    }
    end_holder(&o);
    check_free("own lock");
}
/* the handle is closed while its request retries because the session's page of lock hints is busy (a dead process's
 * counts are being cleared): 50 ms at most; the request may not leave a lock behind. The page's bytes are locked by this
 * test here. */
static void test_closed_in_retry(void)
{
    char save[MAX_PATH], user[64], page[MAX_PATH]; DWORD n = GetEnvironmentVariableA("TT_LOCK_UID", user, sizeof user);
    if (!n) { printf("hint page: TT_LOCK_UID is not set\n"); fails++; return; }
    snprintf(page, sizeof page, "Z:\\dev\\shm\\titania-%s-flocks", user);
    { HANDLE h = open_file(0); CHECK(lock(h, 0, 1, EXCL | NOW), "LockFileEx"); CloseHandle(h); }   /* (makes the page) */
    HANDLE pg = CreateFileA(page, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(pg != INVALID_HANDLE_VALUE, "%s", page);
    int busy = 0;
    for (DWORD b = 1; b < 1024; b++) busy += lock(pg, b, 1, EXCL | NOW);
    CHECK(busy >= 1022, "the hint bytes: %d", busy);   /* all but that of the page's own locks */
    strcpy(save, path);
    int closed[2] = { 0, 0 }, taken = 0;
    LARGE_INTEGER t0, t1, hz; QueryPerformanceFrequency(&hz);
    for (int i = 0; i < 16; i++) {   /* (a name whose byte is that one is not held up) */
        int async = i & 1;
        snprintf(path, sizeof path, "%s.%d", save, i);
        waiter w; memset(&w, 0, sizeof w);
        w.h = open_file(async ? FILE_FLAG_OVERLAPPED : 0); w.len = 100; w.flags = EXCL;
        QueryPerformanceCounter(&t0);
        w.thread = CreateThread(NULL, 0, wait_thread, &w, 0, NULL);
        while (!w.entered) Sleep(0);
        Sleep(5);
        CloseHandle(w.h);
        QueryPerformanceCounter(&t1);
        /* closed before the 50 ms were over */
        int early = WaitForSingleObject(w.thread, 0) == WAIT_TIMEOUT && t1.QuadPart - t0.QuadPart < hz.QuadPart / 25;
        CHECK(WaitForSingleObject(w.thread, SOON) == WAIT_OBJECT_0, "the call ends");
        closed[async] += early;
        /* an overlapped request gets nothing once CloseHandle has returned (Win11 26100, RUN4-ANSWERS.md Q51: 60 rounds, never
         * late); a synchronous call may finish with the lock there, as CloseHandle waits for it */
        taken += early && async && w.ok;
        CloseHandle(w.thread);
    }
    CloseHandle(pg);
    CHECK(closed[0] && closed[1], "a close during the retry: %d, %d", closed[0], closed[1]);
    CHECK(!taken, "%d of %d overlapped requests got the lock after CloseHandle", taken, closed[1]);
    for (int i = 0; i < 16; i++) {
        snprintf(path, sizeof path, "%s.%d", save, i);
        check_free("closed in the retry");
        DeleteFileA(path);
    }
    printf("closed in the retry: %d and %d of 8, %d taken\n", closed[0], closed[1], taken);
    strcpy(path, save);
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 4 && !strcmp(argv[1], "hold")) return hold(argv + 2);
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    GetTempPathA(MAX_PATH - 20, path); strcat(path, "lockwait.dat");
    if (argc > 1 && !strcmp(argv[1], "poll")) { poll = 1; argc = 1; }
    test_wake(self, 0);
    if (argc > 1) test_wake(argv[1], 1);
    test_abandon(argc > 1 ? argv[1] : self);
    test_own(self);
    test_closed_in_retry();
    CHECK(DeleteFileA(path), "DeleteFile");
    if (fails) { printf("LOCKWAIT FAIL (%d)\n", fails); return 1; }
    printf("LOCKWAIT OK\n");
    return 0;
}
