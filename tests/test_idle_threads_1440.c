/*
 * Threads that wait do not look around in between (wave 1440, siblings of the clock in test_idle_clock_1440).
 *
 *  - a blocking ReadFile on a named pipe whose other end is in another process looked for data every 5 ms: 200
 *    wake-ups a second for each such thread, for as long as nothing came (src/pipe.cpp pipe_recv). What the looks
 *    were for still works: a write larger than the pipe's buffer, at any moment, and DisconnectNamedPipe; and two
 *    reads that share one message: the second slept on, as the rest of the message was no longer in the socket (it
 *    wakes that one, and no read of another pipe). The process has one inotify instance for all of them, and a read
 *    that TerminateThread ends gives back what it held;
 *  - XInput's thread woke 4 times a second without a pad (src/xinput.cpp);
 *  - a Media Foundation renderer's thread woke 20 times a second without samples (src/mfsinks.cpp);
 *  - IAsyncReader::WaitForNext(INFINITE) woke 10 times a second (src/dshow_source.cpp).
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dshow.h>
#include <mfidl.h>
#include <mfapi.h>
#include <xinput.h>
#include "linux_id.h"

static int fails;
static DWORD pipe_tid, reader_tid;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* how often each thread of a process went to sleep so far (Linux' counts), without the clock's thread */
struct count { DWORD tid; char name[24]; ULONGLONG n; };
static int counts(DWORD pid, struct count *c, int max)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW fd; char l[256]; int k = 0;
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\*", linux_id(pid));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "/proc/%lu/task", pid);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.' || k == max) continue;
        swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%ls\\status", linux_id(pid), fd.cFileName);
        FILE *s = _wfopen(p, L"r");
        memset(&c[k], 0, sizeof c[k]);
        c[k].tid = windows_id(wcstoul(fd.cFileName, NULL, 10));
        while (s && fgets(l, sizeof l, s)) {
            if (!strncmp(l, "Name:", 5)) sscanf(l + 5, "%23s", c[k].name);
            if (!strncmp(l, "voluntary_ctxt_switches:", 24)) c[k].n = _strtoui64(l + 24, NULL, 10);
        }
        if (s) fclose(s);
        if (strcmp(c[k].name, "tt-kuser")) k++;
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return k;
}
static ULONGLONG sum_of_counts(const DWORD *pid, int procs)
{
    static struct count c[256]; ULONGLONG n = 0;
    for (int p = 0; p < procs; p++) for (int i = counts(pid[p], c, 256); i--; ) if (c[i].tid != GetCurrentThreadId()) n += c[i].n;
    return n;
}
/* until the counts stand still for 100 ms (a read looks around for 100 ms before it settles) */
static ULONGLONG count_of(DWORD pid, DWORD tid)
{
    static struct count c[256];
    for (int i = counts(pid, c, 256); i--; ) if (c[i].tid == tid) return c[i].n;
    return 0;
}
static void settle(const DWORD *pid, int procs)
{
    ULONGLONG n = sum_of_counts(pid, procs), was;
    DWORD t0 = GetTickCount();
    do { was = n; Sleep(100); n = sum_of_counts(pid, procs); } while (n != was && GetTickCount() - t0 < 5000);
}
/* no thread of these processes may wake up more than twice in a second. Not this thread: it reads files, and sleeps when
 * they are not in memory */
static void check_idle(const DWORD *pid, int procs)
{
    static struct count a[2][256], b[2][256];
    int na[2], nb[2];
    for (int p = 0; p < procs; p++) na[p] = counts(pid[p], a[p], 256);
    Sleep(1000);
    for (int p = 0; p < procs; p++) nb[p] = counts(pid[p], b[p], 256);
    for (int p = 0; p < procs; p++) for (int i = 0; i < nb[p]; i++) {
        if (b[p][i].tid == GetCurrentThreadId()) continue;
        ULONGLONG n = b[p][i].n;
        for (int j = 0; j < na[p]; j++) if (a[p][j].tid == b[p][i].tid) n -= a[p][j].n;
        CHECK(n <= 2, "%s: thread %lu%s woke up %llu times in a second", p ? "the child" : "this process", b[p][i].tid,
              b[p][i].tid == pipe_tid ? " (ReadFile on the pipe)" : b[p][i].tid == reader_tid ? " (WaitForNext)" : "", n);
    }
}

/* ---- pipes: the parent writes to the pipes 1, the child reads them, one thread for each, and reports each read through pipe 2 */
#define QUOTA 4096
#define PIPES 6
struct report { DWORD ok, err, n, sum, pipe; };
static BYTE data[200000];
static DWORD sum_of(const BYTE *p, DWORD n) { DWORD s = 0; while (n--) s += *p++; return s; }

static HANDLE pipe_in(const char *name, int i)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "\\\\.\\pipe\\%s_%d", name, i);
    return CreateFileA(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
}
/* the threads of the six reads, as the child names them */
static DWORD *shared_ids(void) { return MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, PIPES * sizeof(DWORD), "tt_idle_ids"), FILE_MAP_ALL_ACCESS, 0, 0, 0); }
static HANDLE out, in[PIPES];
static DWORD WINAPI reader(void *pipe)
{
    enum { ROOM = 65536 };
    BYTE *b = malloc(ROOM);
    struct report r; DWORD w;
    do {
        r.n = 0;
        r.pipe = (DWORD)(DWORD_PTR)pipe;
        r.ok = ReadFile(in[r.pipe], b, ROOM, &r.n, NULL);
        r.err = r.ok ? 0 : GetLastError();
        r.sum = sum_of(b, r.n);
        if (!WriteFile(out, &r, sizeof r, &w, NULL)) return 2;
    } while (r.ok);
    return 0;
}
static int child(void)
{
    HANDLE t[PIPES];
    DWORD c, bad = 0, *id = shared_ids();
    if (!id) return 3;
    out = CreateFileA("\\\\.\\pipe\\tt_idle_2", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (out == INVALID_HANDLE_VALUE) return 1;
    for (int i = 0; i < PIPES; i++) {
        if ((in[i] = pipe_in("tt_idle_1", i)) == INVALID_HANDLE_VALUE) return 1;
        t[i] = CreateThread(NULL, 0, reader, (void *)(DWORD_PTR)i, 0, &id[i]);
    }
    SetEvent(OpenEventA(EVENT_MODIFY_STATE, FALSE, "tt_idle_reading"));
    WaitForMultipleObjects(PIPES, t, TRUE, INFINITE);
    for (int i = 0; i < PIPES; i++) if (!GetExitCodeThread(t[i], &c) || c) bad = 2;
    return bad;
}

/* files of this process that Linux describes with a line that begins with `what` */
static int descriptors(DWORD pid, const char *what)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW fd; char l[256]; int n = 0;
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\fdinfo\\*", linux_id(pid));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "/proc/%lu/fdinfo", pid);
    if (f == INVALID_HANDLE_VALUE) return -1;
    do {
        if (fd.cFileName[0] == '.') continue;
        swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\fdinfo\\%ls", linux_id(pid), fd.cFileName);
        FILE *s = _wfopen(p, L"r");
        BOOL is = FALSE;
        while (s && fgets(l, sizeof l, s)) is |= !strncmp(l, what, strlen(what));
        if (s) fclose(s);
        n += is;
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return n;
}

/* two threads each read one byte of the same message. The second is suspended while the message comes, so it finds the
 * socket empty when it goes on: what it waits for is the rest that the first one left */
#define SHARED 8
static DWORD WINAPI one_byte(void *h) { BYTE b; DWORD n = 0; return ReadFile(h, &b, 1, &n, NULL) && n == 1 ? b : 1000; }
static int sharing_child(void)
{
    HANDLE t[2 * SHARED];
    DWORD a, b;
    for (int i = 0; i < SHARED; i++) {
        HANDLE h = pipe_in("tt_idle_shared", i);
        if (h == INVALID_HANDLE_VALUE) return 1;
        t[i] = CreateThread(NULL, 0, one_byte, h, 0, NULL);
        t[SHARED + i] = CreateThread(NULL, 0, one_byte, h, 0, NULL);
    }
    Sleep(200);   /* (a read looks around for 100 ms before it settles) */
    for (int i = 0; i < SHARED; i++) if (SuspendThread(t[SHARED + i]) != 0) return 3;
    SetEvent(OpenEventA(EVENT_MODIFY_STATE, FALSE, "tt_idle_suspended"));
    WaitForMultipleObjects(SHARED, t, TRUE, INFINITE);
    for (int i = 0; i < SHARED; i++) ResumeThread(t[SHARED + i]);
    WaitForMultipleObjects(SHARED, t + SHARED, TRUE, INFINITE);
    for (int i = 0; i < SHARED; i++) if (!GetExitCodeThread(t[i], &a) || !GetExitCodeThread(t[SHARED + i], &b) || a != 'a' || b != 'b') return 2;
    return 0;
}
static int watches(DWORD pid) { return descriptors(pid, "eventfd-count:") + descriptors(pid, "inotify wd:"); }
/* 20 threads that end in such a read leave nothing behind, and a read after them does not look around */
static int killed_child(void)
{
    enum { N = 20 };
    HANDLE t[N], h = pipe_in("tt_idle_killed", 0);
    DWORD tid, me = GetCurrentProcessId();
    static struct count c[256];
    ULONGLONG n[2] = { 0 };
    if (h == INVALID_HANDLE_VALUE) return 1;
    int before = watches(me);
    for (int i = 0; i < N; i++) t[i] = CreateThread(NULL, 0, one_byte, h, 0, NULL);
    Sleep(200);
    for (int i = 0; i < N; i++) if (!TerminateThread(t[i], 0) || WaitForSingleObject(t[i], 5000)) return 2;
    int after = watches(me);
    CHECK(after <= before + 1, "20 reads that TerminateThread ended: %d event and inotify descriptors, before %d", after, before);
    t[0] = CreateThread(NULL, 0, one_byte, h, 0, &tid);
    Sleep(250);
    for (int k = 0; k < 2; k++) { for (int i = counts(me, c, 256); i--; ) if (c[i].tid == tid) n[k] = c[i].n; if (!k) Sleep(300); }
    CHECK(n[0] && n[1] - n[0] <= 2, "a read after them woke up %llu times in 0.3 s", n[1] - n[0]);
    fflush(stdout);
    return fails ? 3 : 0;
}
static HANDLE start(const char *what, DWORD *pid)
{
    char me[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, what);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess %s: %lu", what, GetLastError());
    if (!ok) return NULL;
    CloseHandle(pi.hThread);
    *pid = pi.dwProcessId;
    return pi.hProcess;
}

static struct { HANDLE h, got_all; volatile LONG want, bytes, sum; } to[PIPES];
static HANDLE got_end;
static volatile LONG ended, ended_well;
static DWORD WINAPI reports(void *p)
{
    struct report r; DWORD n;
    while (ReadFile(p, &r, sizeof r, &n, NULL) && n == sizeof r && r.pipe < PIPES) {
        if (!r.ok) {
            if (r.err == ERROR_PIPE_NOT_CONNECTED) ended_well++;
            if (++ended == PIPES) { SetEvent(got_end); break; }
            continue;
        }
        InterlockedExchangeAdd(&to[r.pipe].sum, r.sum);
        if (InterlockedExchangeAdd(&to[r.pipe].bytes, r.n) + (LONG)r.n == to[r.pipe].want) SetEvent(to[r.pipe].got_all);
    }
    return 0;
}
/* the end of an overlapped write, at most 5 s from now */
static BOOL written(HANDLE p, OVERLAPPED *o, DWORD *w)
{
    if (!WaitForSingleObject(o->hEvent, 5000)) return GetOverlappedResult(p, o, w, FALSE);
    CancelIoEx(p, o);
    SetLastError(WAIT_TIMEOUT);
    return FALSE;
}
static BOOL send_and_wait(int i, DWORD n)
{
    OVERLAPPED o = { 0 }; DWORD w = 0;
    HANDLE p = to[i].h;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    to[i].bytes = to[i].sum = 0; to[i].want = n;
    BOOL ok = WriteFile(p, data, n, NULL, &o) || GetLastError() == ERROR_IO_PENDING;
    CHECK(ok, "WriteFile %lu: %lu", n, GetLastError());
    DWORD r = ok ? WaitForSingleObject(to[i].got_all, 5000) : WAIT_FAILED;
    CHECK(r == WAIT_OBJECT_0, "pipe %d: %lu bytes written, %ld read", i, n, to[i].bytes);
    if (r == WAIT_OBJECT_0) {
        CHECK(WaitForSingleObject(o.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(p, &o, &w, FALSE) && w == n, "the write of %lu: %lu, %lu", n, w, GetLastError());
        CHECK((DWORD)to[i].sum == sum_of(data, n), "%lu bytes: other data", n);
    } else CancelIoEx(p, &o);
    CloseHandle(o.hEvent);
    return r == WAIT_OBJECT_0;
}
/* sizes around the quota */
static const DWORD size[PIPES] = { 1, QUOTA, QUOTA + 1, 3 * QUOTA, 100000, sizeof data };
static DWORD WINAPI back_to_back(void *pipe)
{
    BOOL go = TRUE;
    for (int i = 0; go && i < 50; i++) go = send_and_wait((int)(DWORD_PTR)pipe, size[i % 4] + i + 50 * (DWORD)(DWORD_PTR)pipe);
    return 0;
}
static HANDLE pipe_out(const char *name, int i, DWORD type)
{
    char n[MAX_PATH];
    snprintf(n, sizeof n, "\\\\.\\pipe\\%s_%d", name, i);
    HANDLE p = CreateNamedPipeA(n, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, type, 1, QUOTA, QUOTA, 0, NULL);
    CHECK(p != INVALID_HANDLE_VALUE, "%s: %lu", n, GetLastError());
    return p;
}
/* returns when the other end is open */
static BOOL connected(HANDLE p)
{
    OVERLAPPED o = { 0 }; DWORD n;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL ok = ConnectNamedPipe(p, &o);
    DWORD e = GetLastError();
    if (!ok && e == ERROR_IO_PENDING) ok = WaitForSingleObject(o.hEvent, 10000) == WAIT_OBJECT_0 && GetOverlappedResult(p, &o, &n, FALSE);
    ok |= e == ERROR_PIPE_CONNECTED;
    CHECK(ok, "connect: %lu", GetLastError());
    CloseHandle(o.hEvent);
    return ok;
}
/* the same with both ends in this process */
static void test_shared_here(void)
{
    HANDLE server = pipe_out("tt_idle_here", 0, PIPE_TYPE_MESSAGE), h = pipe_in("tt_idle_here", 0), t[2];
    DWORD w, c[2] = { 0 };
    connected(server);
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, one_byte, h, 0, NULL);
    Sleep(30);
    CHECK(SuspendThread(t[1]) == 0, "SuspendThread: %lu", GetLastError());
    OVERLAPPED o = { 0 };
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK((WriteFile(server, "ab", 2, NULL, &o) || GetLastError() == ERROR_IO_PENDING) && written(server, &o, &w) && w == 2, "the message: %lu", GetLastError());
    CHECK(WaitForSingleObject(t[0], 2000) == WAIT_OBJECT_0, "the first read of a byte waits on");
    ResumeThread(t[1]);
    CHECK(WaitForSingleObject(t[1], 2000) == WAIT_OBJECT_0, "two reads of one byte in one process, one message of two: a read waits on");
    for (int i = 0; i < 2; i++) { GetExitCodeThread(t[i], &c[i]); CloseHandle(t[i]); }
    CHECK(c[0] == 'a' && c[1] == 'b', "the reads of one byte: %lu, %lu", c[0], c[1]);
    CloseHandle(o.hEvent); CloseHandle(server); CloseHandle(h);
}
static void test_pipe(void)
{
    HANDLE shared[SHARED], writer[PIPES];
    for (int i = 0; i < PIPES; i++) { to[i].h = pipe_out("tt_idle_1", i, 0); to[i].got_all = CreateEventA(NULL, FALSE, FALSE, NULL); }
    for (int i = 0; i < SHARED; i++) shared[i] = pipe_out("tt_idle_shared", i, PIPE_TYPE_MESSAGE);
    HANDLE p2 = CreateNamedPipeA("\\\\.\\pipe\\tt_idle_2", PIPE_ACCESS_INBOUND, 0, 1, QUOTA, QUOTA, 0, NULL);
    CHECK(p2 != INVALID_HANDLE_VALUE, "pipe 2: %lu", GetLastError());
    static struct count before[256], after[256];
    HANDLE dying_pipe = pipe_out("tt_idle_killed", 0, 0);
    DWORD pids[2] = { GetCurrentProcessId() }, sharing_pid, dying_pid, w, c;
    HANDLE suspended = CreateEventA(NULL, TRUE, FALSE, "tt_idle_suspended"), ids_there = CreateEventA(NULL, TRUE, FALSE, "tt_idle_reading");
    DWORD *id = shared_ids();
    HANDLE reading = start("child", &pids[1]), sharing = start("shared", &sharing_pid), dying = start("killed", &dying_pid);
    if (!reading || !sharing || !dying) goto out;
    BOOL all = connected(dying_pipe);
    for (int i = 0; i < PIPES; i++) all &= connected(to[i].h);
    for (int i = 0; i < SHARED; i++) all &= connected(shared[i]);
    if (!all) goto out;   /* (without the other end the next one waits for ever) */
    CHECK(ConnectNamedPipe(p2, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect: %lu", GetLastError());
    got_end = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (DWORD i = 0; i < sizeof data; i++) data[i] = (BYTE)(i * 7 + (i >> 8));
    HANDLE t = CreateThread(NULL, 0, reports, p2, 0, &pipe_tid);
    CHECK(id && WaitForSingleObject(ids_there, 10000) == WAIT_OBJECT_0, "the child's reads");
    /* the other children do their work before the second that is measured */
    CHECK(WaitForSingleObject(dying, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(dying, &c) && c == 0, "reads that TerminateThread ends: %lu", c);
    CHECK(WaitForSingleObject(suspended, 5000) == WAIT_OBJECT_0, "the reads of one byte do not wait");
    for (int i = 0; id && i < PIPES; i++) for (int k = 0; k < 200 && count_of(pids[1], id[i]) < 1; k++) Sleep(10);
    settle(pids, 2);
    int nb;
    for (int i = 0; id && i < PIPES; i++) {
        ULONGLONG n = count_of(pids[1], id[i]);
        /* Windows 11 26100: 2 to 4 switches from the thread's creation until it waits, then none (run 25, sweep403, x64 and x86:
         * q1440.six.byte_pipes.0 and .1, q1440.read.byte_pipe.0 to .2, q1440.read.message_pipe.0 to .2) */
        CHECK(n >= 1 && n <= 5, "read %d (thread %lu) woke up %llu times until it settled", i, id[i], n);
    }
    c = descriptors(pids[1], "inotify wd:");
    CHECK(c <= 1, "%lu inotify instances for the %d reads of a process", c, PIPES);
    check_idle(pids, 2);

    nb = counts(pids[1], before, 256);
    for (int i = 0; i < SHARED; i++) {
        OVERLAPPED o = { 0 };
        o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK((WriteFile(shared[i], "ab", 2, NULL, &o) || GetLastError() == ERROR_IO_PENDING) && written(shared[i], &o, &w) && w == 2, "message %d: %lu", i, GetLastError());
        CloseHandle(o.hEvent);
    }
    /* (before the large writes: those wake every read) */
    CHECK(WaitForSingleObject(sharing, 2000) == WAIT_OBJECT_0, "two reads of one byte, one message of two: a read waits on");
    CHECK(GetExitCodeProcess(sharing, &c) && c == 0, "the reads of one byte: %lu", c);
    TerminateProcess(sharing, 9);
    for (int i = counts(pids[1], after, 256); i--; ) for (int j = 0; j < nb; j++)
        if (after[i].tid == before[j].tid) CHECK(after[i].n - before[j].n <= 1, "%d messages of another pipe woke a read %llu times", SHARED, after[i].n - before[j].n);
    test_shared_here();

    /* a reader that has waited for long, and one that is just about to */
    BOOL go = TRUE;
    for (int i = 0; go && i < 12; i++) {
        if (i >= 6) Sleep(10);
        LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
        go = send_and_wait(i % 6, size[i % 6]);
        QueryPerformanceCounter(&t1);
        CHECK(t1.QuadPart - t0.QuadPart < 5000000, "%lu bytes took %lld ms", size[i % 6], (t1.QuadPart - t0.QuadPart) / 10000);
    }
    for (int i = 0; i < PIPES; i++) writer[i] = CreateThread(NULL, 0, back_to_back, (void *)(DWORD_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(PIPES, writer, TRUE, 20000) == WAIT_OBJECT_0, "the writes back to back");
    Sleep(50);
    for (int i = 0; i < PIPES; i++) CHECK(DisconnectNamedPipe(to[i].h), "DisconnectNamedPipe: %lu", GetLastError());
    CHECK(WaitForSingleObject(got_end, 5000) == WAIT_OBJECT_0 && ended_well == PIPES, "the blocked reads after DisconnectNamedPipe: %ld of %d ended, %ld with ERROR_PIPE_NOT_CONNECTED", ended, PIPES, ended_well);
    CHECK(WaitForSingleObject(reading, 5000) == WAIT_OBJECT_0, "the child goes on reading");
    TerminateProcess(reading, 9);
    TerminateProcess(dying, 9);
    WaitForSingleObject(t, 5000);
    CloseHandle(t); CloseHandle(reading); CloseHandle(sharing); CloseHandle(dying); CloseHandle(dying_pipe); CloseHandle(suspended); CloseHandle(p2);
    for (int i = 0; i < PIPES; i++) { CloseHandle(writer[i]); CloseHandle(to[i].h); CloseHandle(to[i].got_all); }
    for (int i = 0; i < SHARED; i++) CloseHandle(shared[i]);
    return;
out:   /* (a child that lives on keeps the pipe open that the runner reads this test's output from) */
    if (reading) TerminateProcess(reading, 9);
    if (sharing) TerminateProcess(sharing, 9);
    if (dying) TerminateProcess(dying, 9);
}

static DWORD WINAPI next_sample(void *p)
{
    IMediaSample *s; DWORD_PTR user;
    return IAsyncReader_WaitForNext((IAsyncReader *)p, INFINITE, &s, &user);
}
/* everything that waits, waits at the same time */
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* what a run that is ended from outside has found */
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    if (argc > 1 && !strcmp(argv[1], "shared")) return sharing_child();
    if (argc > 1 && !strcmp(argv[1], "killed")) return killed_child();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    DWORD (WINAPI *get)(DWORD, XINPUT_STATE *) = (void *)GetProcAddress(LoadLibraryA("xinput1_4.dll"), "XInputGetState");
    XINPUT_STATE st;
    CHECK(get && get(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "there is a pad: run with an empty TITANIA_INPUT_DIR");

    IMFMediaSink *sink = NULL;
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup %lx", hr);
    hr = MFCreateAudioRenderer(NULL, &sink);
    CHECK(hr == S_OK && sink, "MFCreateAudioRenderer %lx", hr);

    IBaseFilter *f = NULL; IFileSourceFilter *src = NULL; IEnumPins *e = NULL; IPin *pin = NULL; IAsyncReader *r = NULL;
    WCHAR me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    if (hr == S_OK) hr = IBaseFilter_QueryInterface(f, &IID_IFileSourceFilter, (void **)&src);
    if (hr == S_OK) hr = IFileSourceFilter_Load(src, me, NULL);
    if (hr == S_OK) hr = IBaseFilter_EnumPins(f, &e);
    if (hr == S_OK) hr = IEnumPins_Next(e, 1, &pin, NULL);
    if (hr == S_OK) hr = IPin_QueryInterface(pin, &IID_IAsyncReader, (void **)&r);
    CHECK(hr == S_OK, "the file source: %lx", hr);
    HANDLE t = hr == S_OK ? CreateThread(NULL, 0, next_sample, r, 0, &reader_tid) : NULL;

    test_pipe();

    if (t) {
        DWORD c = 0;
        CHECK(IAsyncReader_BeginFlush(r) == S_OK, "BeginFlush");
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &c) && FAILED((HRESULT)c), "WaitForNext after BeginFlush: %lx", c);
        IAsyncReader_EndFlush(r);
    }
    if (sink) CHECK(IMFMediaSink_Shutdown(sink) == S_OK, "Shutdown");
    MFShutdown();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("IDLE THREADS 1440 OK\n");
    return 0;
}
