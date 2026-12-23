/* Wave 1440 TM-1: when threads and processes were created and ended, their CPU times and exit codes. Windows takes the
 * times from the precise clock as it happens (Windows Server 2025 10.0.26100.34034, sweep119_win26100_{x64,x86}.tsv 271-274,
 * q1440.times.*: no creation and no exit time after a precise read that followed the wait, no creation time before one
 * that preceded the start, no time that changes later). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <restartmanager.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)

typedef struct { ULONGLONG created, ended, kernel, user; } times_;
static ULONGLONG u64(FILETIME f) { return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static ULONGLONG now(void) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); return u64(f); }
static times_ thread_times(HANDLE h)
{
    FILETIME c, e, k, u; times_ t = { 0 };
    CHECK(GetThreadTimes(h, &c, &e, &k, &u), "%lu", GetLastError());
    t.created = u64(c); t.ended = u64(e); t.kernel = u64(k); t.user = u64(u);
    return t;
}
static times_ process_times(HANDLE h)
{
    FILETIME c, e, k, u; times_ t = { 0 };
    CHECK(GetProcessTimes(h, &c, &e, &k, &u), "%lu", GetLastError());
    t.created = u64(c); t.ended = u64(e); t.kernel = u64(k); t.user = u64(u);
    return t;
}
static bool same(times_ a, times_ b) { return !memcmp(&a, &b, sizeof a); }

static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static DWORD WINAPI sleeper(void *p) { Sleep((DWORD)(ULONG_PTR)p); return 0; }
static DWORD WINAPI spinner(void *p) { SetEvent((HANDLE)p); for (volatile int i = 0; ; i++) { } return 0; }
typedef struct { times_ last; ULONG64 cycles; } burn_;
/* uses 40 ms of processor time in both modes and leaves what it saw of it last */
static void burn(burn_ *b)
{
    do {
        for (volatile int i = 0; i < 20000; i++) { }
        for (int i = 0; i < 20; i++) VirtualFree(VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), 0, MEM_RELEASE);
        b->last = thread_times(GetCurrentThread());
    } while (b->last.kernel + b->last.user < 400000);
    QueryThreadCycleTime(GetCurrentThread(), &b->cycles);
}
static DWORD WINAPI burner(void *p) { burn((burn_ *)p); return 0; }

static void test_exit_time(void)
{
    for (int i = 0; i < 60; i++) {
        ULONGLONG before = now();
        HANDLE h = CreateThread(NULL, 0, i % 3 ? nothing : sleeper, (void *)(ULONG_PTR)(i % 3 ? 0 : 2), 0, NULL);
        CHECK(h && WaitForSingleObject(h, 5000) == WAIT_OBJECT_0);
        ULONGLONG after = now();
        times_ t = thread_times(h);
        CHECK(t.created >= before && t.ended >= t.created && t.ended <= after, "round %d: created %lld, ended %lld (100 ns after the wait)", i,
              (long long)(t.created - after), (long long)(t.ended - after));
        CloseHandle(h);
    }
    /* asked for the first time 300 ms after the end: ended by itself, by TerminateThread, before its start */
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE h[3] = { CreateThread(NULL, 0, nothing, NULL, 0, NULL), CreateThread(NULL, 0, spinner, ready, 0, NULL), CreateThread(NULL, 0, nothing, NULL, CREATE_SUSPENDED, NULL) };
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    CHECK(TerminateThread(h[1], 5) && TerminateThread(h[2], 6));
    CHECK(WaitForMultipleObjects(3, h, TRUE, 5000) == WAIT_OBJECT_0);
    ULONGLONG after = now();
    Sleep(300);
    for (int i = 0; i < 3; i++) {
        times_ t = thread_times(h[i]);
        CHECK(t.ended >= t.created && t.ended <= after, "thread %d ended %lld (100 ns after the wait)", i, (long long)(t.ended - after));
        CHECK(same(t, thread_times(h[i])), "thread %d", i);
        CloseHandle(h[i]);
    }
    CloseHandle(ready);
}
/* the times of the first of more than 4096 ended threads stay what they were (bug: all were forgotten at 4096) */
static void test_many(void)
{
    enum { N = 4200 };
    static HANDLE h[N];
    times_ first = { 0 };
    int bad = 0;
    for (int i = 0; i < N; i++) {
        h[i] = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
        if (!h[i] || WaitForSingleObject(h[i], 5000) != WAIT_OBJECT_0) { CHECK(0, "thread %d: %lu", i, GetLastError()); break; }
        ULONGLONG after = now();
        times_ t = thread_times(h[i]);
        if (!i) first = t;
        bad += t.ended > after;
    }
    CHECK(!bad, "%d", bad);
    CHECK(same(first, thread_times(h[0])));
    for (int i = 0; i < N; i++) if (h[i]) CloseHandle(h[i]);
}
/* an ended thread keeps its processor time, also when Linux gave its id to another one */
static void test_cpu(void)
{
    burn_ b = { { 0 } };
    HANDLE h = CreateThread(NULL, 0, burner, &b, 0, NULL);
    CHECK(h && WaitForSingleObject(h, 20000) == WAIT_OBJECT_0);
    times_ t = thread_times(h), p = process_times(GetCurrentProcess());
    CHECK(t.kernel >= b.last.kernel && t.user >= b.last.user, "kernel %llu of %llu, user %llu of %llu", t.kernel, b.last.kernel, t.user, b.last.user);
    CHECK(t.kernel + t.user <= t.ended - t.created + 200000, "%llu used in %llu", t.kernel + t.user, t.ended - t.created);
    CHECK(p.kernel + p.user >= t.kernel + t.user, "the process %llu, its thread %llu", p.kernel + p.user, t.kernel + t.user);
    ULONG64 cycles = 0;
    CHECK(QueryThreadCycleTime(h, &cycles) && cycles >= b.cycles && b.cycles, "%llu cycles of %llu", cycles, b.cycles);
    for (int i = 0; i < 20; i++) { HANDLE o = CreateThread(NULL, 0, nothing, NULL, 0, NULL); WaitForSingleObject(o, 5000); CloseHandle(o); }
    CHECK(same(t, thread_times(h)));
    CloseHandle(h);
}

/* ---- processes. The child's page: */
typedef struct { times_ self; burn_ b; DWORD tid, stopped, kept; } page_;
static HANDLE main_thread, go;
static DWORD WINAPI after_main(void *p) { (void)p; WaitForSingleObject(main_thread, INFINITE); ExitProcess(21); }
static DWORD WINAPI after_go(void *p) { (void)p; WaitForSingleObject(go, 20000); ExitProcess(21); }
static DWORD WINAPI short_life(void *p) { (void)p; WaitForSingleObject(go, 20000); return 9; }
static page_ *kept_page;
static DWORD WINAPI stops_main(void *p)   /* the primary thread is on its way out (TITANIA_TEST_IO_PAUSE) */
{
    Sleep(300);
    kept_page->stopped = WaitForSingleObject(main_thread, 0) == WAIT_TIMEOUT;
    if (p) { TerminateThread(main_thread, 5); WaitForSingleObject(main_thread, 20000); }
    ExitProcess(21);
}
/* ExitProcess has ended the other threads here */
static void NTAPI at_end(PVOID inst, DWORD reason, PVOID reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_DETACH && kept_page) GetExitCodeThread(main_thread, &kept_page->kept);
}
__attribute__((section(".CRT$XLC"), used)) static PIMAGE_TLS_CALLBACK at_end_p = at_end;
static int child(char **argv)
{
    HANDLE m = (HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 16);
    page_ *pg = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(page_));
    go = (HANDLE)(ULONG_PTR)strtoull(argv[4], NULL, 16);
    if (!pg) return 90;
    pg->self = process_times(GetCurrentProcess());
    if (!strcmp(argv[2], "own")) {   /* the primary thread ends with 17, the process right after it with 21 */
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
        /* on one processor, with its time slice used up: the thread it wakes as it ends runs before it goes on (a third of the runs) */
        DWORD_PTR all = 1, sys;
        GetProcessAffinityMask(GetCurrentProcess(), &all, &sys);
        for (DWORD n = GetCurrentProcessId() % 8; n && all & (all - 1); n--) all &= all - 1;
        SetProcessAffinityMask(GetCurrentProcess(), all & (0 - all));
        CreateThread(NULL, 0, after_main, NULL, 0, NULL);
        Sleep(5);
        for (ULONGLONG t = now(); now() - t < 50000; ) { }
        ExitThread(17);
    }
    if (!strcmp(argv[2], "terminated") || !strcmp(argv[2], "exited")) {   /* stopped while it ends with 17 */
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
        kept_page = pg;
        CreateThread(NULL, 0, stops_main, (void *)(ULONG_PTR)(argv[2][0] == 't'), 0, NULL);
        ExitThread(17);
    }
    if (!strcmp(argv[2], "holds")) {   /* a file open */
        HANDLE f = CreateFileA(argv[5], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        InterlockedExchange((LONG *)&pg->tid, f != INVALID_HANDLE_VALUE ? 1 : 2);
        WaitForSingleObject(go, 20000);
    }
    if (!strcmp(argv[2], "burn")) {   /* the primary thread ends, the process when it is told */
        CreateThread(NULL, 0, after_go, NULL, 0, NULL);
        burn(&pg->b);
        ExitThread(17);
    }
    if (!strcmp(argv[2], "second")) {
        HANDLE t = CreateThread(NULL, 0, short_life, NULL, 0, NULL);
        InterlockedExchange((LONG *)&pg->tid, (LONG)GetThreadId(t));
        WaitForSingleObject(t, 20000);
        Sleep(20000);   /* (terminated) */
    }
    return 33;
}
static page_ *pg;
static HANDLE map_h, go_h;
static char held[MAX_PATH];
static BOOL start(const char *mode, PROCESS_INFORMATION *pi)
{
    char exe[MAX_PATH], cmd[2 * MAX_PATH + 96];
    STARTUPINFOA si = { sizeof si };
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --child %s %llx %llx \"%s\"", exe, mode, (unsigned long long)(ULONG_PTR)map_h, (unsigned long long)(ULONG_PTR)go_h, held);
    memset(pg, 0, sizeof *pg);
    ResetEvent(go_h);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi);
    CHECK(ok, "CreateProcess %lu", GetLastError());
    return ok;
}
static void end(PROCESS_INFORMATION *pi) { CloseHandle(pi->hThread); CloseHandle(pi->hProcess); }
static DWORD WINAPI waits_any(void *p) { return WaitForMultipleObjects(2, (HANDLE *)p, FALSE, 20000); }
static void test_process(void)
{
    PROCESS_INFORMATION pi;
    DWORD code;
    for (int i = 0; i < 6; i++) {
        ULONGLONG before = now();
        if (!start("plain", &pi)) return;
        ULONGLONG made = now();
        times_ p = process_times(pi.hProcess), t = thread_times(pi.hThread);
        CHECK(p.created >= before && p.created <= made, "created %lld after the read before CreateProcess, %lld before the one after it (100 ns)",
              (long long)(p.created - before), (long long)(made - p.created));
        CHECK(t.created >= p.created, "the primary thread %lld before its process", (long long)(p.created - t.created));
        /* the process is signalled first; as soon as somebody sees that, its primary thread has ended too, with its code.
         * (Not recorded: question 130 for the next Windows run asks which of the two is signalled first) */
        HANDLE both[2] = { pi.hProcess, pi.hThread };
        CHECK(waits_any(both) == WAIT_OBJECT_0, "the thread was signalled first");
        DWORD w = WaitForSingleObject(pi.hThread, 0);
        CHECK(w == WAIT_OBJECT_0 && GetExitCodeThread(pi.hThread, &code) && code == 33, "wait %lu, code %lu", w, code);
        ULONGLONG after = now();
        Sleep(i ? 0 : 300);
        times_ pe = process_times(pi.hProcess), te = thread_times(pi.hThread);
        CHECK(pe.created == p.created && pg->self.created == p.created, "created: running %llu, ended %llu, itself %llu", p.created, pe.created, pg->self.created);
        CHECK(pe.ended >= pe.created && pe.ended <= after, "ended %lld after the wait", (long long)(pe.ended - after));
        /* (question 130 as well: the thread not after its process) */
        CHECK(te.created >= pe.created && te.ended >= te.created && te.ended <= pe.ended, "thread %llu to %llu, process %llu to %llu", te.created, te.ended, pe.created, pe.ended);
        CHECK(same(pe, process_times(pi.hProcess)) && same(te, thread_times(pi.hThread)));
        end(&pi);
    }
    /* a primary thread with an exit code of its own keeps it (bug: the process's, when that ended right after it), and a
     * wait on it succeeds at once when its process has ended (whichever is signalled first: question 130) */
    int wrong = 0, runs = 0;
    PROCESS_INFORMATION some[8];
    for (int i = 0; i < 24; i++) {
        if (!(i % 8)) for (int j = 0; j < 8; j++) if (!start("own", &some[j])) return;
        pi = some[i % 8];
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 21, "%lu", code);
        if (WaitForSingleObject(pi.hThread, 0) != WAIT_OBJECT_0) runs++;
        else if (!GetExitCodeThread(pi.hThread, &code) || code != 17) wrong++;
        end(&pi);
    }
    CHECK(!wrong, "the process's exit code: %d of 24", wrong);
    CHECK(!runs, "not ended with its process: %d of 24", runs);
    /* it ends long before its process: its time is that of its end, its processor time stays when the process goes */
    if (!start("burn", &pi)) return;
    CHECK(WaitForSingleObject(pi.hThread, 20000) == WAIT_OBJECT_0);
    ULONGLONG after = now();
    Sleep(300);
    times_ t = thread_times(pi.hThread);
    CHECK(t.ended >= t.created && t.ended <= after, "ended %lld after the wait", (long long)(t.ended - after));
    CHECK(t.kernel >= pg->b.last.kernel && t.user >= pg->b.last.user, "kernel %llu of %llu, user %llu of %llu", t.kernel, pg->b.last.kernel, t.user, pg->b.last.user);
    SetEvent(go_h);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(same(t, thread_times(pi.hThread)));
    CHECK(process_times(pi.hProcess).ended > after);
    end(&pi);
    /* another thread of it, opened by its id */
    if (!start("second", &pi)) return;
    for (int i = 0; i < 2000 && !InterlockedCompareExchange((LONG *)&pg->tid, 0, 0); i++) Sleep(5);
    HANDLE h = OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION, FALSE, pg->tid);
    CHECK(h, "OpenThread(%lu) %lu", pg->tid, GetLastError());
    SetEvent(go_h);
    CHECK(WaitForSingleObject(h, 20000) == WAIT_OBJECT_0);
    after = now();
    Sleep(300);
    t = thread_times(h);
    CHECK(t.created >= process_times(pi.hProcess).created && t.ended >= t.created && t.ended <= after, "created %llu, ended %llu (%lld after the wait)", t.created, t.ended, (long long)(t.ended - after));
    TerminateProcess(pi.hProcess, 1);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(same(t, thread_times(h)));
    CloseHandle(h);
    end(&pi);
}
/* the Restart Manager names a process by its id and the creation time GetProcessTimes gives (bug: up to 1 s apart) */
static void test_restart_manager(void)
{
    PROCESS_INFORMATION pi;
    WCHAR key[CCH_RM_SESSION_KEY + 1] = { 0 }, name[MAX_PATH];
    char dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    CHECK(GetTempFileNameA(dir, "tt", 0, held));
    if (!start("holds", &pi)) return;
    for (int i = 0; i < 2000 && !InterlockedCompareExchange((LONG *)&pg->tid, 0, 0); i++) Sleep(5);
    CHECK(pg->tid == 1, "%lu", pg->tid);
    HMODULE rm = LoadLibraryA("rstrtmgr.dll");
    __typeof__(RmStartSession) *start_session = (void *)GetProcAddress(rm, "RmStartSession");
    __typeof__(RmRegisterResources) *resources = (void *)GetProcAddress(rm, "RmRegisterResources");
    __typeof__(RmGetList) *list = (void *)GetProcAddress(rm, "RmGetList");
    __typeof__(RmEndSession) *end_session = (void *)GetProcAddress(rm, "RmEndSession");
    CHECK(start_session && resources && list && end_session);
    if (start_session && resources && list && end_session) {
        DWORD session = 0, reasons = 0, found = 0, r;
        UINT need = 0, n = 8;
        RM_PROCESS_INFO info[8];
        MultiByteToWideChar(CP_ACP, 0, held, -1, name, MAX_PATH);
        const WCHAR *names[] = { name };
        CHECK(!(r = start_session(&session, 0, key)), "%lu", r);
        CHECK(!(r = resources(session, 1, names, 0, NULL, 0, NULL)), "%lu", r);
        CHECK(!(r = list(session, &need, &n, info, &reasons)), "%lu", r);
        times_ t = process_times(pi.hProcess);
        for (UINT i = 0; !r && i < n; i++) {
            if (info[i].Process.dwProcessId != pi.dwProcessId) continue;
            found++;
            CHECK(u64(info[i].Process.ProcessStartTime) == t.created, "%lld00 ns after GetProcessTimes' creation time", (long long)(u64(info[i].Process.ProcessStartTime) - t.created));
        }
        CHECK(found == 1, "%lu of %u", found, n);
        end_session(session);
    }
    SetEvent(go_h);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    end(&pi);
    DeleteFileA(held);
}
/* test_thread_times_1440 kept, with TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,2000: a primary thread that ends with
 * 17 and is stopped by TerminateThread(5) or ExitProcess(21) before it is through keeps 17, for its own process and for its
 * creator (bug: 5 or 21 for the one, 17 for the other). (What Windows gives then: question 130) */
static void test_kept(void)
{
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    for (int i = 0; i < 2; i++) {
        if (!start(i ? "exited" : "terminated", &pi)) return;
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(pg->stopped, "the thread had ended: no pause");
        CHECK(GetExitCodeThread(pi.hThread, &code) && code == 17 && pg->kept == 17, "%s: %lu for the creator, %lu inside", i ? "ExitProcess" : "TerminateThread", code, pg->kept);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 21, "%lu", code);
        end(&pi);
    }
}
int main(int argc, char **argv)
{
    if (argc > 4 && !strcmp(argv[1], "--child")) return child(argv);
    setvbuf(stdout, NULL, _IONBF, 0);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    map_h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(page_), NULL);
    pg = MapViewOfFile(map_h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(page_));
    go_h = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(pg && go_h);
    if (argc > 1 && !strcmp(argv[1], "kept")) {
        if (pg) test_kept();
        if (!fails) printf("TEST_THREAD_TIMES_1440 KEPT OK\n");
        return fails ? 1 : 0;
    }
    test_exit_time();
    test_many();
    test_cpu();
    if (pg) { test_process(); test_restart_manager(); }
    if (!fails) printf("TEST_THREAD_TIMES_1440 OK\n");
    return fails ? 1 : 0;
}
