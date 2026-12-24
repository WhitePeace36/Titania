/* Threads of another process, and debuggers that never wait (REMOTE-B: DBG-3, DBG-4, RMR-2, RMR-5, THR32-2)
 *   wait: a handle to a thread of another process is signalled when the thread ends, however it ends, and has its exit code; a wait
 *         with a limit keeps it. run_tests.sh runs it with the kernel's thread descriptors refused, too (tests/no_thread_pidfd.py)
 *   last: the handle of a thread that TerminateThread ends is signalled last: its stack is free and its I/O cancelled by then
 *   held: DebugActiveProcess of a program whose loader lock is held, or was left by an ended thread: back at once with every event,
 *         the break-in too (its thread needs no loader lock), and no DLL twice when the lock comes free (RUN28 JW, sweep444)
 *   reused: a DLL that was told with the attach goes, the next one has its LOAD_DLL (RBV-2)
 *   storm: a debugged program whose one thread loads DLLs while another starts threads does not stand still at an event (NCH-2)
 *   again: a debugger lets go and attaches again while DLLs load: neither hangs, no event of the old time comes (DCS-3). A test hook
 *         (TitaniaDebugTest 10) makes the time long in which a thread has the event lock and has not sent yet */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { MANY = 70, CODE = 37 };
struct shared { volatile LONG tid[8], many[MANY], go[8], go_many, quit, locked, unlock, ran, block_attach; ULONG64 volatile handle; void *volatile base[2]; };
static struct shared *sh;
static char self[MAX_PATH], map_name[64];

static double now(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000 / (double)f.QuadPart;
}
static void until(volatile LONG *v, DWORD ms) { for (ULONGLONG end = GetTickCount64() + ms; !*v && GetTickCount64() < end; ) Sleep(1); }
static HANDLE start(const char *how, DWORD *pid)
{
    char cmd[2 * MAX_PATH];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    memset(sh, 0, sizeof *sh);
    snprintf(cmd, sizeof cmd, "\"%s\" target %s %s", self, map_name, how);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CloseHandle(pi.hThread);
    *pid = pi.dwProcessId;
    until(&sh->ran, 10000);
    CHECK(sh->ran);
    return pi.hProcess;
}

/* ---- the target */
/* a thread's start with the loader lock held (DLL_THREAD_ATTACH, the program's own callback) that does not come back */
static void WINAPI tls_wait(void *base, DWORD reason, void *r)
{
    (void)base; (void)r;
    if (reason != DLL_THREAD_ATTACH || !sh || InterlockedExchange(&sh->block_attach, 0) != 1) return;
    sh->locked = 1;
    while (!sh->unlock) Sleep(1);
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK tls_wait_p = tls_wait;
static DWORD WINAPI worker(void *arg)
{
    const INT_PTR i = (INT_PTR)arg;
    sh->tid[i] = (LONG)GetCurrentThreadId();
    while (!sh->go[i]) Sleep(1);
    if (i == 1) ExitThread(41);
    return 40 + (DWORD)i;
}
static DWORD WINAPI one_of_many(void *arg)
{
    sh->many[(INT_PTR)arg] = (LONG)GetCurrentThreadId();
    while (!sh->go_many) Sleep(1);
    return 1000 + (DWORD)(INT_PTR)arg;
}
/* LDR_DLL_NOTIFICATION_DATA begins with Flags, FullDllName, BaseDllName (PCUNICODE_STRING) */
struct notified { ULONG flags; void *full; struct { USHORT len, max; WCHAR *s; } *name; void *base; };
static void CALLBACK hung_import(ULONG reason, const struct notified *d, void *ctx)
{
    (void)ctx;
    if (reason != 1 || d->name->len < 20 || _wcsnicmp(d->name->s, L"unload_dep", 10)) return;
    sh->locked = 1;
    while (!sh->unlock) Sleep(1);
}
static DWORD WINAPI loads(void *arg)
{
    LONG (WINAPI *notify)(ULONG, void *, void *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
    void *cookie;
    (void)arg;
    notify(0, hung_import, NULL, &cookie);
    sh->base[0] = LoadLibraryA("unload_dll.dll");
    sh->base[1] = GetModuleHandleA("unload_dep.dll");
    return 0;
}
static DWORD WINAPI locks(void *arg)
{
    LONG (WINAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    LONG (WINAPI *unlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG_PTR cookie = 0;
    (void)arg;
    lock(0, NULL, &cookie);
    sh->locked = 1;
    while (!sh->unlock) Sleep(1);
    unlock(0, cookie);
    return 0;
}
static DWORD WINAPI nothing(void *arg) { (void)arg; return 0; }
static DWORD WINAPI starts(void *arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) { HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t); }
    return 0;
}
static DWORD WINAPI reloads(void *arg)
{
    for (int i = 0; arg ? i < 40 : !sh->quit; i++) { HMODULE m = LoadLibraryA("unload_dep.dll"); if (!m) sh->base[1] = &fails; FreeLibrary(m); }
    return 0;
}
static int target(const char *how)
{
    HANDLE h[8], t;
    if (!strcmp(how, "reused")) {
        HMODULE m = LoadLibraryExA("unload_dep.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
        sh->base[0] = m;
        sh->ran = 1;
        until(&sh->unlock, 10000);
        FreeLibrary(m);
        m = LoadLibraryA("unload_dll.dll");
        sh->base[0] = GetModuleHandleA("unload_dep.dll");   /* (it needs that one) */
        sh->base[1] = m;
        until(&sh->quit, 10000);
        return CODE;
    }
    if (!strcmp(how, "storm")) {
        sh->ran = 1;
        until(&sh->go[0], 10000);
        h[0] = CreateThread(NULL, 0, starts, NULL, 0, NULL);
        h[1] = CreateThread(NULL, 0, reloads, (void *)1, 0, NULL);
        WaitForMultipleObjects(2, h, TRUE, INFINITE);
        return CODE;
    }
    if (!strcmp(how, "again")) {
        LONG_PTR (WINAPI *hook)(int, ULONG_PTR, const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaDebugTest");
        if (!hook || hook(10, 5, NULL) != 1) return 1;
        for (int i = 0; i < 4; i++) h[i] = CreateThread(NULL, 0, reloads, NULL, 0, NULL);
        sh->ran = 1;
        WaitForMultipleObjects(4, h, TRUE, INFINITE);
        return CODE;
    }
    if (!strcmp(how, "wait")) {
        for (INT_PTR i = 0; i < 8; i++) h[i] = CreateThread(NULL, 0, worker, (void *)i, 0, NULL);
        for (INT_PTR i = 0; i < MANY; i++) CloseHandle(CreateThread(NULL, 0, one_of_many, (void *)i, 0, NULL));
        for (int i = 0; i < 8; i++) until(&sh->tid[i], 5000);
        for (int i = 0; i < MANY; i++) until(&sh->many[i], 5000);
        sh->handle = (ULONG_PTR)h[4];
        sh->ran = 1;
        until(&sh->go[2], 10000);
        TerminateThread(h[2], 42);
    } else {
        if (!strcmp(how, "attach")) sh->block_attach = 1;
        t = CreateThread(NULL, 0, !strcmp(how, "lock") || !strcmp(how, "lock_ended") ? locks : loads, NULL, 0, NULL);
        until(&sh->locked, 5000);
        if (strstr(how, "ended")) TerminateThread(t, 0);
        sh->ran = 1;
    }
    until(&sh->quit, 10000);
    return CODE;
}

/* ---- the program that waits */
/* the thread ends while we wait for it, or has ended; its code */
static void ends_with(HANDLE t, DWORD want)
{
    DWORD code = 0;
    const double t0 = now();
    CHECK(WaitForSingleObject(t, 1500) == WAIT_OBJECT_0);
    CHECK(now() - t0 < 1000);
    CHECK(GetExitCodeThread(t, &code) && code == want);
    if (code != want) printf("  code %lu, not %lu\n", code, want);
    CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0);
}
static HANDLE open(LONG tid)
{
    HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)tid);
    CHECK(t);
    return t;
}
static void test_wait(void)
{
    DWORD pid, code, tid;
    HANDLE p = start("wait", &pid), t[8], all[MANY], dup = NULL, r;
    for (int i = 0; i < 8; i++) t[i] = open(sh->tid[i]);
    for (int i = 0; i < MANY; i++) all[i] = open(sh->many[i]);
    /* a limit is kept while it runs, and no time is lost over a look */
    double t0 = now();
    CHECK(WaitForSingleObject(t[0], 60) == WAIT_TIMEOUT);
    t0 = now() - t0;
    CHECK(t0 >= 59 && t0 < 500);
    CHECK(WaitForSingleObject(t[0], 0) == WAIT_TIMEOUT);
    CHECK(GetExitCodeThread(t[0], &code) && code == STILL_ACTIVE);
    CHECK(WaitForMultipleObjects(8, t, FALSE, 20) == WAIT_TIMEOUT);
    /* it returns; ExitThread; its process ends it; we end it */
    for (int i = 0; i < 2; i++) { sh->go[i] = 1; ends_with(t[i], 40 + (DWORD)i); }
    sh->go[2] = 1;
    ends_with(t[2], 42);
    CHECK(TerminateThread(t[3], 43));
    ends_with(t[3], 43);
    /* a handle of the other process, duplicated; the last handle of ours was closed before */
    CloseHandle(t[4]);
    CHECK(DuplicateHandle(p, (HANDLE)(ULONG_PTR)sh->handle, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(WaitForSingleObject(dup, 10) == WAIT_TIMEOUT);
    sh->go[4] = 1;
    ends_with(dup, 44);
    /* a thread that we make there; often enough to end before we wait */
    for (int i = 0; i < 8; i++) {
        r = CreateRemoteThread(p, NULL, 0, (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId"), NULL, 0, &tid);
        CHECK(r);
        ends_with(r, pid);
        CloseHandle(r);
        CHECK(!OpenThread(THREAD_ALL_ACCESS, FALSE, tid) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* many at once: more than a process keeps codes of */
    sh->go_many = 1;
    for (int i = 0; i < MANY; i += 35) CHECK(WaitForMultipleObjects(35, all + i, TRUE, 3000) == WAIT_OBJECT_0);
    for (int i = 0; i < MANY; i++) ends_with(all[i], 1000 + (DWORD)i);
    /* one that ends with its process */
    CHECK(WaitForSingleObject(t[5], 0) == WAIT_TIMEOUT);
    sh->quit = 1;
    ends_with(t[5], CODE);
    CHECK(WaitForSingleObject(p, 3000) == WAIT_OBJECT_0);
    ends_with(t[6], CODE);
    CloseHandle(p);
    p = start("wait", &pid);
    r = open(sh->tid[0]);
    CHECK(TerminateProcess(p, 9));
    ends_with(r, 9);
}
/* the thread has ended by the time we hold a handle to it: TITANIA_TEST_LOOK_DELAY waits between the question and the handle */
static DWORD WINAPI let_go(void *arg) { (void)arg; Sleep(30); sh->go[1] = 1; return 0; }
static void test_just(void)
{
    DWORD pid;
    HANDLE p = start("wait", &pid), mine = CreateThread(NULL, 0, let_go, NULL, 0, NULL), t = open(sh->tid[1]);
    ends_with(t, 41);
    CHECK(WaitForSingleObject(mine, 1000) == WAIT_OBJECT_0);
    sh->quit = sh->go[2] = 1;
    CHECK(WaitForSingleObject(p, 3000) == WAIT_OBJECT_0);
}

static HANDLE pipe_end, victim, ready;
static OVERLAPPED ov;
static char into[16];
static void *volatile stack_at;
static DWORD WINAPI reads(void *arg)
{
    char here;
    (void)arg;
    stack_at = &here;
    ReadFile(pipe_end, into, sizeof into, NULL, &ov);
    SetEvent(ready);
    Sleep(INFINITE);
    return 0;
}
static volatile LONG bad_stack, bad_io, bad_event;
static DWORD WINAPI watches(void *arg)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (arg) while (WaitForSingleObject(victim, 0) != WAIT_OBJECT_0) { }
    else WaitForSingleObject(victim, INFINITE);
    const DWORD status = (DWORD)*(volatile ULONG_PTR *)&ov.Internal;
    VirtualQuery(stack_at, &mbi, sizeof mbi);
    bad_io += status != 0xC0000120u;
    bad_stack += mbi.State != MEM_FREE;
    bad_event += WaitForSingleObject(ov.hEvent, 0) != WAIT_OBJECT_0;
    return 0;
}
static void test_last(void)
{
    HANDLE other = CreateNamedPipeA("\\\\.\\pipe\\tt_remote_wait_1440", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 64, 64, 0, NULL);
    pipe_end = CreateFileA("\\\\.\\pipe\\tt_remote_wait_1440", GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(other != INVALID_HANDLE_VALUE && pipe_end != INVALID_HANDLE_VALUE);
    ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (INT_PTR i = 0; i < 60; i++) {
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        victim = CreateThread(NULL, 0, reads, NULL, 0, NULL);
        CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0);
        HANDLE w = CreateThread(NULL, 0, watches, (void *)(i & 1), 0, NULL);
        Sleep(1);
        CHECK(TerminateThread(victim, 5));
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeThread(victim, &code) && code == 5);
        CloseHandle(w); CloseHandle(victim); CloseHandle(ov.hEvent);
    }
    if (bad_stack || bad_io || bad_event) printf("  of 60: stack there %ld, read pending %ld, event not set %ld\n", bad_stack, bad_io, bad_event);
    CHECK(!bad_stack); CHECK(!bad_io); CHECK(!bad_event);
}

static struct { int process, dlls, breaks, exits, other, early; DWORD code; void *base[256]; } ev;
static void events(DWORD first, DWORD next)
{
    DEBUG_EVENT e;
    for (DWORD wait = first; !ev.exits && WaitForDebugEvent(&e, wait); wait = next) {
        DWORD how = DBG_CONTINUE;
        ev.early += e.dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT && !ev.process;   /* an event before the process is there */
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: ev.process++; CloseHandle(e.u.CreateProcessInfo.hFile); break;
        case LOAD_DLL_DEBUG_EVENT: if (ev.dlls < 256) ev.base[ev.dlls++] = e.u.LoadDll.lpBaseOfDll; CloseHandle(e.u.LoadDll.hFile); break;
        case EXCEPTION_DEBUG_EVENT:
            if (e.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) ev.breaks++;
            else { ev.other++; how = DBG_EXCEPTION_NOT_HANDLED; }
            break;
        case EXIT_PROCESS_DEBUG_EVENT: ev.exits++; ev.code = e.u.ExitProcess.dwExitCode; break;
        }
        CHECK(ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how));
    }
}
static int seen(void *base) { int n = 0; for (int i = 0; i < ev.dlls; i++) n += ev.base[i] == base; return n; }
static void held(const char *how)
{
    DWORD pid, code = 0;
    HANDLE p = start(how, &pid);
    memset(&ev, 0, sizeof ev);
    CHECK(sh->locked);
    double t0 = now();
    CHECK(DebugActiveProcess(pid));
    t0 = now() - t0;
    CHECK(t0 < 150);
    if (t0 >= 150) printf("  %s: %.0f ms\n", how, t0);
    events(0, 300);
    CHECK(ev.process == 1 && ev.dlls >= 3 && !ev.exits && !ev.other);
    CHECK(ev.breaks == 1);   /* the break-in, with the lock still held */
    CHECK(DebugBreakProcess(p));
    events(1000, 200);
    CHECK(ev.breaks == 2);
    sh->unlock = 1;
    if (!strcmp(how, "callback")) {
        for (int i = 0; i < 100 && !sh->base[1]; i++) events(10, 0);
        CHECK(sh->base[0] && sh->base[1] && seen(sh->base[0]) == 1 && seen(sh->base[1]) == 1);
    }
    sh->quit = 1;
    events(3000, 3000);
    for (int i = 0; i < ev.dlls; i++) CHECK(seen(ev.base[i]) == 1);
    CHECK(ev.exits == 1 && ev.code == CODE && !ev.other);
    CHECK(WaitForSingleObject(p, 2000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code) && code == CODE);
    if (fails) { printf("  %s: %d process, %d dlls, %d breaks, %d exits, code %lx\n", how, ev.process, ev.dlls, ev.breaks, ev.exits, code); TerminateProcess(p, 1); }
    CloseHandle(p);
}
/* a DLL without load notifications goes and the next ones come, perhaps with its memory: each has its LOAD_DLL */
static void test_reused(void)
{
    DWORD pid;
    HANDLE p = start("reused", &pid);
    memset(&ev, 0, sizeof ev);
    CHECK(DebugActiveProcess(pid));
    for (int k = 0; k < 40 && !ev.breaks; k++) events(100, 0);
    const int before = ev.dlls;
    CHECK(sh->base[0] && seen(sh->base[0]) == 1);
    sh->unlock = 1;
    for (int i = 0; i < 100 && !sh->base[1]; i++) events(10, 0);
    int n[2] = { 0, 0 };
    for (int i = before; i < ev.dlls; i++) for (int k = 0; k < 2; k++) n[k] += ev.base[i] == sh->base[k];
    printf("  %d DLLs at the attach, %d later: unload_dep.dll %d, unload_dll.dll %d\n", before, ev.dlls - before, n[0], n[1]);
    CHECK(sh->base[0] && sh->base[1] && n[0] == 1 && n[1] == 1);
    sh->quit = 1;
    events(3000, 3000);
    CHECK(ev.exits == 1 && ev.code == CODE && !ev.other);
    CHECK(WaitForSingleObject(p, 2000) == WAIT_OBJECT_0);
    CloseHandle(p);
}
static void test_storm(void)
{
    DWORD pid;
    HANDLE p = start("storm", &pid);
    memset(&ev, 0, sizeof ev);
    CHECK(DebugActiveProcess(pid));
    events(0, 100);
    sh->go[0] = 1;
    DEBUG_EVENT e;
    double gap = 0, t0 = now(), last = t0;
    int n = 0;
    for (BOOL more = TRUE; more && WaitForDebugEvent(&e, 3000); n++) {
        const double t = now();
        if (t - last > gap) gap = t - last;
        more = e.dwDebugEventCode != EXIT_PROCESS_DEBUG_EVENT;
        if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) CloseHandle(e.u.LoadDll.hFile);
        CHECK(ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE));
        last = now();
    }
    printf("  %d events in %.0f ms, longest wait %.0f ms\n", n, now() - t0, gap);
    CHECK(n >= 160 && gap < 200);
    CHECK(WaitForSingleObject(p, 2000) == WAIT_OBJECT_0);
    CloseHandle(p);
}
static DWORD WINAPI debugs_again(void *arg)
{
    const DWORD pid = *(DWORD *)arg;
    for (int i = 0; i < 8; i++) {
        memset(&ev, 0, sizeof ev);
        CHECK(DebugActiveProcess(pid));
        DebugSetProcessKillOnExit(FALSE);
        for (int k = 0; k < 40 && !ev.breaks; k++) events(100, 0);
        CHECK(ev.process == 1 && ev.breaks == 1 && !ev.early && !ev.other);
        CHECK(DebugActiveProcessStop(pid));
    }
    return 0;
}
static void test_again(void)
{
    DWORD pid, code = 0;
    HANDLE p = start("again", &pid), t = CreateThread(NULL, 0, debugs_again, &pid, 0, NULL);
    const DWORD r = WaitForSingleObject(t, 4000);
    CHECK(r == WAIT_OBJECT_0);
    if (r) { TerminateProcess(p, 1); ExitProcess(1); }
    sh->quit = 1;
    CHECK(WaitForSingleObject(p, 2000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code) && code == CODE && !sh->base[1]);
    CloseHandle(p);
}

int main(int argc, char **argv)
{
    HANDLE m;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 1;
    GetModuleFileNameA(NULL, self, sizeof self);
    if (argc > 3) snprintf(map_name, sizeof map_name, "%s", argv[2]);
    else snprintf(map_name, sizeof map_name, "remote_wait_%lu", GetCurrentProcessId());
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map_name);
    sh = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *sh) : NULL;
    if (!sh) return 99;
    if (!strcmp(argv[1], "target")) return target(argv[3]);
    if (!strcmp(argv[1], "wait")) test_wait();
    else if (!strcmp(argv[1], "just")) test_just();
    else if (!strcmp(argv[1], "last")) test_last();
    else if (!strcmp(argv[1], "reused")) test_reused();
    else if (!strcmp(argv[1], "storm")) test_storm();
    else if (!strcmp(argv[1], "again")) test_again();
    else if (!strcmp(argv[1], "held") && argc > 2) held(argv[2]);
    else return 1;
    if (!fails) printf("REMOTE WAIT %s OK\n", argv[1]);
    return fails != 0;
}
