/* One process works on another one that is just starting, and that it has not created (REMOTE-A: DBG-1, 2, 4, 8, 9): mod loaders,
 * overlays, crash reporters and debuggers wait for a program to appear and reach for it at once. Three processes: we, a launcher that
 * creates the target, and the target. The launcher tells its id as soon as CreateProcess has returned, long before its image is mapped.
 *   thread:  VirtualAllocEx, WriteProcessMemory, CreateRemoteThread(LoadLibraryA)
 *   suspend: NtSuspendProcess first, then the same, then NtResumeProcess; and a target that stays CREATE_SUSPENDED
 *   attach:  DebugActiveProcess: the events in order, the program's own exit code
 *   load:    DebugActiveProcess while the program is in a slow LoadLibrary: each DLL once (RMR-2)
 *   hang:    the same when the callback in the LoadLibrary does not return; a second debugger after the first (RMU-1)
 *   ended:   the same when its thread was ended by TerminateThread
 *   exit:    a debugged process ends while its threads end: EXIT_PROCESS comes, nothing hangs (RMT-1, RMT-2)
 *   lock:    DebugActiveProcess of a program that holds its loader lock (a DllMain that hangs)
 *   busy:    with TITANIA_TEST_HB_WORK_DELAY=600: five thread calls at once do not hold up everybody else's
 *   keep:    thread calls one after the other, with a pause as long as the target keeps a connection, from two threads */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <mmsystem.h>
#include <objbase.h>
#include <commctrl.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

struct shared { volatile LONG pid, ran, quit, loaded, locked, unlock, code, tid[5], count, tls, regions, detach_regions; void *volatile base[2]; };
static struct shared *sh;
static char self[MAX_PATH], map_name[64];
enum { CODE = 37 };
/* the DLLs of an ordinary program: its start takes a moment */
void *volatile imports[] = { MessageBoxA, TextOutA, RegOpenKeyA, CoInitialize, timeGetTime, InitCommonControls, SHGetFolderPathA };

static void until(volatile LONG *v, DWORD ms) { for (ULONGLONG end = GetTickCount64() + ms; !*v && GetTickCount64() < end; ) Sleep(1); }
static HANDLE start(const char *role, const char *how, DWORD flags, HANDLE *thread)
{
    char cmd[2 * MAX_PATH];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" %s %s %s", self, role, map_name, how);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi)) return NULL;
    if (thread) *thread = pi.hThread; else CloseHandle(pi.hThread);
    if (!strcmp(role, "target")) InterlockedExchange(&sh->pid, (LONG)pi.dwProcessId);
    return pi.hProcess;
}

/* ---- the target */
/* how many no-suspend regions the calling thread is in, 1 more (0: nobody has looked); TITANIA_TEST_HOOKS=1 */
static LONG regions(void)
{
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    return hook ? 1 + (LONG)hook(0, 0) : -99;
}
/* the first code of the program: before main, before the entry point */
static void WINAPI tls_first(void *base, DWORD reason, void *r)
{
    const char *c = strstr(GetCommandLineA(), " target ");
    (void)base; (void)r;
    if (reason == DLL_PROCESS_DETACH && c && sh) sh->detach_regions = regions();
    if (reason != DLL_PROCESS_ATTACH || !c) return;
    char name[64] = "";
    sscanf(c + 8, "%63s", name);
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
    struct shared *s = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *s) : NULL;
    if (s) s->tls = 1;
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK tls_first_p = tls_first;
/* LDR_DLL_NOTIFICATION_DATA begins with Flags, FullDllName, BaseDllName (PCUNICODE_STRING) */
struct notified { ULONG flags; void *full; struct { USHORT len, max; WCHAR *s; } *name; void *base; };
static void CALLBACK slow_import(ULONG reason, const struct notified *d, void *ctx)
{
    (void)ctx;
    if (reason != 1 || d->name->len < 20 || _wcsnicmp(d->name->s, L"unload_dep", 10)) return;
    sh->locked = 1;
    Sleep(1000);
    sh->locked = 0;
}
/* as slow_import, but it returns only when it is told to */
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
    return 0;
}
static DWORD WINAPI hold_lock(void *arg)
{
    LONG (WINAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    LONG (WINAPI *unlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG_PTR cookie = 0;
    (void)arg;
    lock(0, NULL, &cookie);
    sh->locked = 1;
    until(&sh->unlock, 2500);
    sh->locked = 0;
    unlock(0, cookie);
    return 0;
}
static DWORD WINAPI counter(void *arg)
{
    sh->tid[(INT_PTR)arg] = (LONG)GetCurrentThreadId();
    while (!sh->quit) { InterlockedIncrement(&sh->count); Sleep(1); }
    return 0;
}
static DWORD WINAPI ends(void *arg) { WaitForSingleObject(arg, INFINITE); return 0; }
static int target(const char *how)
{
    if (!strcmp(how, "ends")) {   /* threads end while the process does */
        HANDLE all = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 8; i++) CloseHandle(CreateThread(NULL, 0, ends, all, 0, NULL));
        SetEvent(all);
        ExitProcess(CODE);
    }
    if (!strcmp(how, "frozen")) {   /* ... while a thread has frozen the process for its event, which is not out yet */
        LONG_PTR (WINAPI *hook)(int, ULONG_PTR, const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaDebugTest");
        if (hook(10, 60, NULL) != 1) ExitProcess(1);
        CloseHandle(CreateThread(NULL, 0, ends, GetCurrentProcess(), 0, NULL));
        Sleep(20);
        ExitProcess(CODE);
    }
    if (!strcmp(how, "load")) {
        LONG (WINAPI *notify)(ULONG, void *, void *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
        void *cookie;
        notify(0, slow_import, NULL, &cookie);
        sh->base[0] = LoadLibraryA("unload_dll.dll");
        sh->base[1] = GetModuleHandleA("unload_dep.dll");
    }
    if (!strcmp(how, "lock")) CloseHandle(CreateThread(NULL, 0, hold_lock, NULL, 0, NULL));
    if (!strcmp(how, "threads")) for (INT_PTR i = 0; i < 5; i++) CloseHandle(CreateThread(NULL, 0, counter, (void *)i, 0, NULL));
    if (!strcmp(how, "hang") || !strcmp(how, "ended")) {
        HANDLE t = CreateThread(NULL, 0, loads, NULL, 0, NULL);
        until(&sh->locked, 5000);
        if (*how == 'e') TerminateThread(t, 0);
        CloseHandle(t);
        sh->ran = 1;
        for (ULONGLONG end = GetTickCount64() + 8000; !sh->quit && GetTickCount64() < end; Sleep(1)) InterlockedIncrement(&sh->count);
    }
    sh->ran = 1;
    until(&sh->quit, 8000);
    sh->loaded = GetModuleHandleA("version.dll") != NULL;
    sh->regions = regions();
    return CODE;
}
/* ---- its creator */
static int launch(const char *how)
{
    HANDLE thread, p;
    DWORD code = 0;
    const BOOL held = !strcmp(how, "held");
    if (!strcmp(how, "plain")) SetEnvironmentVariableA("TT_TEST_START_DELAY_MS", "200");   /* (its start is not over before we are there) */
    p = start("target", how, held ? CREATE_SUSPENDED : 0, &thread);
    if (!p) return 1;
    if (held) { until(&sh->unlock, 8000); if (ResumeThread(thread) != 1) return 2; }
    if (WaitForSingleObject(p, 15000)) { TerminateProcess(p, 1); return 3; }
    GetExitCodeProcess(p, &code);
    sh->code = (LONG)code;
    return 0;
}

/* ---- we: a target of the given kind, open as soon as it has an id, or (listed) is in the list of processes */
static HANDLE launcher;
static BOOL in_list(DWORD pid)
{
    PROCESSENTRY32 e = { sizeof e };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    BOOL more = Process32First(s, &e);
    while (more && e.th32ProcessID != pid) more = Process32Next(s, &e);
    CloseHandle(s);
    return more;
}
static HANDLE find(const char *how, BOOL listed)
{
    memset(sh, 0, sizeof *sh);
    launcher = start("launch", how, 0, NULL);
    CHECK(launcher);
    for (ULONGLONG end = GetTickCount64() + 10000; !sh->pid && GetTickCount64() < end; ) YieldProcessor();
    for (ULONGLONG end = GetTickCount64() + 10000; listed && !in_list((DWORD)sh->pid) && GetTickCount64() < end; ) { }
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, (DWORD)sh->pid);
    CHECK(h);
    CHECK(!sh->ran || strcmp(how, "plain"));   /* (else it is no longer starting) */
    return h;
}
/* it goes on and ends by itself; its creator saw the same */
static void finish(HANDLE h, BOOL loaded)
{
    DWORD code = 0;
    sh->quit = 1;
    CHECK(WaitForSingleObject(h, 4000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(h, &code) && code == CODE);
    if (code != CODE) { printf("  the target ended with %08lx\n", code); TerminateProcess(h, 1); }
    CHECK(WaitForSingleObject(launcher, 4000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(launcher, &code) && code == 0);
    CHECK(sh->code == CODE && sh->ran);
    CHECK(sh->loaded == loaded);
    if (getenv("TITANIA_TEST_HOOKS")) CHECK(sh->regions == 1 && sh->detach_regions == 1);   /* its main thread is in none (RMU-3) */
    CloseHandle(h); CloseHandle(launcher);
}
static HANDLE inject(HANDLE h)
{
    static const char dll[] = "version.dll";
    SIZE_T n = 0;
    char back[sizeof dll] = "";
    void *page = VirtualAllocEx(h, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page);
    CHECK(WriteProcessMemory(h, page, dll, sizeof dll, &n) && n == sizeof dll);
    CHECK(ReadProcessMemory(h, page, back, sizeof back, &n) && !memcmp(back, dll, sizeof dll));
    HANDLE t = CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA"), page, 0, NULL);
    CHECK(t);
    return t;
}
static void injected(HANDLE t)
{
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, 4000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(t, &code) && code && code != STILL_ACTIVE && code != 0xC0000005);
    CloseHandle(t);
}
static void test_thread(void)
{
    for (int listed = 0; listed < 2; listed++) {
        HANDLE h = find("plain", listed);
        injected(inject(h));
        finish(h, TRUE);
    }
}
static void test_suspend(void)
{
    LONG (WINAPI *suspend)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendProcess");
    LONG (WINAPI *resume)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtResumeProcess");
    HANDLE h = find("plain", FALSE), t;
    CHECK(suspend(h) == 0);
    const LONG ran = sh->ran;
    CHECK(!sh->ran && !sh->tls);   /* nothing of the program has run */
    t = inject(h);
    CHECK(sh->ran == ran);
    injected(t);
    CHECK(!sh->ran && sh->tls);   /* DBG-5 (Win11 26100 run27 sweep418 rows 3/15/27): remote thread runs process init (TLS), main stays suspended */
    CHECK(resume(h) == 0);
    finish(h, TRUE);

    /* a program that its creator holds suspended for long answers everybody, and its creator */
    h = find("held", FALSE);
    ULONGLONG t0 = GetTickCount64();
    injected(inject(h));
    DWORD old = 0;
    void *page = VirtualAllocEx(h, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(VirtualProtectEx(h, page, 4096, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualFreeEx(h, page, 0, MEM_RELEASE));
    CHECK(GetTickCount64() - t0 < 3000);
    CHECK(!sh->ran);
    sh->unlock = 1;
    finish(h, TRUE);
}
/* the events of a debugged program up to its end; stop: until there is none for so long */
static struct { int process, dlls, dlls_at_break, breaks, exits, other; DWORD code; void *base[256]; } ev;
static void events(DWORD first, DWORD next, void (*at_break)(void))
{
    DEBUG_EVENT e;
    for (DWORD wait = first; !ev.exits && WaitForDebugEvent(&e, wait); wait = next) {
        DWORD how = DBG_CONTINUE;
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            CHECK(!ev.process && !ev.dlls && !ev.breaks);
            ev.process++;
            CloseHandle(e.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT: if (ev.dlls < 256) ev.base[ev.dlls] = e.u.LoadDll.lpBaseOfDll; ev.dlls++; CloseHandle(e.u.LoadDll.hFile); break;
        case EXCEPTION_DEBUG_EVENT:
            if (e.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) { ev.breaks++; ev.dlls_at_break = ev.dlls; if (at_break) at_break(); }
            else { ev.other++; printf("  exception %08lx at %p\n", e.u.Exception.ExceptionRecord.ExceptionCode, e.u.Exception.ExceptionRecord.ExceptionAddress); how = DBG_EXCEPTION_NOT_HANDLED; }
            break;
        case EXIT_PROCESS_DEBUG_EVENT: ev.exits++; ev.code = e.u.ExitProcess.dwExitCode; break;
        }
        CHECK(ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how));
    }
}
static void go_on(void) { sh->quit = 1; }
static void debugged(HANDLE h)
{
    CHECK(ev.process == 1);
    CHECK(ev.dlls_at_break >= 3);   /* ntdll, kernel32, kernelbase at least */
    CHECK(ev.breaks == 1 && !ev.other);
    CHECK(ev.exits == 1 && ev.code == CODE);
    if (ev.exits != 1 || ev.code != CODE) printf("  %d process, %d dlls, %d breaks, %d exits, code %08lx\n", ev.process, ev.dlls, ev.breaks, ev.exits, ev.code);
    finish(h, FALSE);
}
static void test_attach(void)
{
    for (int i = 0; i < 3; i++) {   /* as early as it can be had, then as soon as it is listed, then late in its start */
        HANDLE h = find(i < 2 ? "early" : "plain", i == 1);
        memset(&ev, 0, sizeof ev);
        CHECK(DebugActiveProcess((DWORD)sh->pid));
        if (i == 2) { CHECK(!sh->ran && !sh->tls); Sleep(50); CHECK(!sh->ran && !sh->tls); }   /* it stands until the events are answered */
        events(4000, 4000, go_on);
        debugged(h);
    }
}
static void test_load(void)
{
    HANDLE h = find("load", FALSE);
    memset(&ev, 0, sizeof ev);
    until(&sh->locked, 5000);
    CHECK(sh->locked);
    CHECK(DebugActiveProcess((DWORD)sh->pid));
    events(4000, 4000, go_on);
    int twice = 0, there[2] = { 0, 0 };
    for (int i = 0; i < ev.dlls && i < 256; i++) {
        for (int k = 0; k < i; k++) twice += ev.base[k] == ev.base[i];
        for (int k = 0; k < 2; k++) there[k] += ev.base[i] == sh->base[k];
    }
    CHECK(sh->base[0] && sh->base[1]);
    CHECK(twice == 0);
    CHECK(there[0] == 1 && there[1] == 1);
    debugged(h);
}
static HANDLE hung;
static volatile LONG attached;
static DWORD WINAPI debugs_hung(void *arg)
{
    CHECK(DebugActiveProcess((DWORD)sh->pid));
    attached = 1;
    events(0, 100, NULL);
    CHECK(ev.process == 1 && ev.dlls >= 3 && !ev.exits && !ev.other);
    CHECK(ev.breaks == 1);   /* the break-in needs no loader lock (RUN28 JW, q1440.attach.notification_callback_waits) */
    const LONG was = sh->count;
    Sleep(50);
    CHECK(sh->count != was);   /* the program goes on */
    CHECK(DebugActiveProcessStop((DWORD)sh->pid));
    if (arg) return 0;
    sh->unlock = 1;
    for (int i = 0; i < 200 && !sh->base[0]; i++) Sleep(10);
    CHECK(sh->base[0]);
    memset(&ev, 0, sizeof ev);
    CHECK(DebugActiveProcess((DWORD)sh->pid));   /* the port is free again */
    events(1000, 1000, go_on);
    CHECK(ev.process == 1 && ev.dlls_at_break >= 3 && !ev.other && ev.exits == 1 && ev.code == CODE);
    return 0;
}
static void test_hung(const char *how)
{
    hung = find(how, FALSE);
    memset(&ev, 0, sizeof ev);
    until(&sh->ran, 5000);
    CHECK(sh->ran && sh->locked);
    HANDLE t = CreateThread(NULL, 0, debugs_hung, *how == 'e' ? (void *)how : NULL, 0, NULL);   /* (a debugger is a thread) */
    until(&attached, 4100);
    CHECK(attached);
    if (!attached) { TerminateProcess(hung, 1); TerminateProcess(launcher, 1); ExitProcess(1); }
    CHECK(WaitForSingleObject(t, 4000) == WAIT_OBJECT_0);
    CloseHandle(t);
    finish(hung, FALSE);
}
static void test_exit(void)
{
    for (int i = 0; i < 16 && !fails; i++) {
        HANDLE h = start("target", i ? "ends" : "frozen", DEBUG_ONLY_THIS_PROCESS, NULL);
        CHECK(h);
        memset(&ev, 0, sizeof ev);
        events(2500, 2500, NULL);
        CHECK(ev.process == 1 && ev.breaks == 1 && !ev.other);
        CHECK(ev.exits == 1 && ev.code == CODE);
        CHECK(WaitForSingleObject(h, 2000) == WAIT_OBJECT_0);
        CloseHandle(h);
    }
}
static void test_lock(void)
{
    HANDLE h = find("lock", FALSE);
    until(&sh->locked, 5000);
    CHECK(sh->locked);
    ULONGLONG t0 = GetTickCount64();
    CHECK(DebugActiveProcess((DWORD)sh->pid));
    CHECK(GetTickCount64() - t0 < 1500);
    CHECK(sh->locked);
    events(0, 200, NULL);   /* all that are there, the break-in too (RUN28 JW, q1440.attach.LdrLockLoaderLock_held) */
    CHECK(sh->locked);
    CHECK(ev.process == 1 && ev.dlls >= 3 && ev.breaks == 1 && !ev.exits);
    sh->unlock = 1;
    go_on();
    events(4000, 4000, go_on);
    debugged(h);
}
static HANDLE go, th[5];
static DWORD WINAPI suspender(void *arg)
{
    WaitForSingleObject(go, INFINITE);
    return SuspendThread(th[(INT_PTR)arg]);
}
static void open_threads(void)
{
    for (int i = 0; i < 5; i++) {
        until(&sh->tid[i], 5000);
        th[i] = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)sh->tid[i]);
        CHECK(th[i]);
    }
}
static void test_busy(void)
{
    HANDLE h = find("threads", FALSE), mine[5];
    DWORD n, code;
    open_threads();
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (INT_PTR i = 0; i < 5; i++) mine[i] = CreateThread(NULL, 0, suspender, (void *)i, 0, NULL);
    SetEvent(go);
    Sleep(100);
    ULONGLONG t0 = GetTickCount64();
    CHECK(GetProcessHandleCount(h, &n) && n);
    t0 = GetTickCount64() - t0;
    CHECK(t0 < 300);
    if (t0 >= 300) printf("  %llu ms\n", t0);
    CHECK(WaitForMultipleObjects(5, mine, TRUE, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 5; i++) CHECK(GetExitCodeThread(mine[i], &code) && code == 0);
    LONG was = sh->count;
    Sleep(20);
    CHECK(sh->count == was);   /* all five stand */
    TerminateProcess(h, 0);
    CHECK(WaitForSingleObject(launcher, 4000) == WAIT_OBJECT_0);
    CloseHandle(h);
}
static DWORD WINAPI sampler(void *arg)
{
    const int i = (int)(INT_PTR)arg;
    for (int k = 0; k < 40; k++) {
        CONTEXT c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL;
        CHECK(SuspendThread(th[i]) == 0);
        CHECK(GetThreadContext(th[i], &c));
#ifdef _WIN64
        CHECK(c.Rip && c.Rsp);
#else
        CHECK(c.Eip && c.Esp);
#endif
        CHECK(c.ContextFlags == CONTEXT_FULL);
        CHECK(SetThreadContext(th[i], &c));
        CHECK(SuspendThread(th[i]) == 1);
        CHECK(ResumeThread(th[i]) == 2);
        CHECK(ResumeThread(th[i]) == 1);
    }
    return 0;
}
static void test_keep(void)
{
    HANDLE h = find("threads", FALSE), mine[2];
    DWORD n;
    open_threads();
    for (int round = 0; round < 2; round++) {
        for (INT_PTR i = 0; i < 2; i++) mine[i] = CreateThread(NULL, 0, sampler, (void *)i, 0, NULL);
        CHECK(WaitForMultipleObjects(2, mine, TRUE, 5000) == WAIT_OBJECT_0);
        CHECK(GetProcessHandleCount(h, &n) && n);
        if (!round) Sleep(1100);   /* (the target closes a connection that was silent for a second) */
    }
    LONG was = sh->count;
    Sleep(50);
    CHECK(sh->count != was);   /* they run */
    CHECK(TerminateThread(th[4], 5) && WaitForSingleObject(th[4], 2000) == WAIT_OBJECT_0);
    finish(h, FALSE);
}

int main(int argc, char **argv)
{
    HANDLE m;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 1;
    GetModuleFileNameA(NULL, self, sizeof self);
    if (argc > 3) snprintf(map_name, sizeof map_name, "%s", argv[2]);
    else snprintf(map_name, sizeof map_name, "remote_start_%lu", GetCurrentProcessId());
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, map_name);
    sh = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *sh) : NULL;
    if (!sh) return 99;
    if (!strcmp(argv[1], "target")) return target(argv[3]);
    if (!strcmp(argv[1], "launch")) return launch(argv[3]);
    if (!strcmp(argv[1], "thread")) test_thread();
    else if (!strcmp(argv[1], "suspend")) test_suspend();
    else if (!strcmp(argv[1], "attach")) test_attach();
    else if (!strcmp(argv[1], "exit")) test_exit();
    else if (!strcmp(argv[1], "load")) test_load();
    else if (!strcmp(argv[1], "hang") || !strcmp(argv[1], "ended")) test_hung(argv[1]);
    else if (!strcmp(argv[1], "lock")) test_lock();
    else if (!strcmp(argv[1], "busy")) test_busy();
    else if (!strcmp(argv[1], "keep")) test_keep();
    else return 1;
    if (!fails) printf("REMOTE START %s OK\n", argv[1]);
    return fails != 0;
}
