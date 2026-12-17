/* Wave 1004: Win11 26100 parity for Blueprint #5 (tools/win_probe/proc_oracle.c), process choreography:
 *   PROC_THREAD_ATTRIBUTE_HANDLE_LIST with a handle twice, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS (the reported parent),
 *   DETACHED_PROCESS (no console: GetConsoleCP 0) vs CREATE_NO_WINDOW (a console without a window),
 *   early-bird QueueUserAPC / NtQueueApcThread on a CREATE_SUSPENDED child (after the TLS callbacks, before main),
 *   DebugActiveProcessStop (the debuggee lives on; ERROR_ACCESS_DENIED for a process not debugged),
 *   a job member's children (in the job, CREATE_BREAKAWAY_FROM_JOB refused, ActiveProcessLimit with its IOCP message),
 *   ImpersonateNamedPipeClient at the client's SECURITY_QUALITY_OF_SERVICE level and tracking mode.
 * Roles: "<exe> --role <name> ...", the child's answer in its exit code (TAG | bits).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define TAG 0x40000000u
static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static char g_exe[MAX_PATH];
static volatile LONG g_seq, g_tls_seq, g_apc_seq, g_apc3_seq;
static volatile ULONG_PTR g_apc_arg, g_apc3_sum;

static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r)
{
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH && !g_tls_seq) g_tls_seq = InterlockedIncrement(&g_seq);
}
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK tt_tls_cb_ptr = tls_cb;
static void NTAPI apc_fn(ULONG_PTR p) { g_apc_arg = p; g_apc_seq = InterlockedIncrement(&g_seq); }
static void NTAPI apc3_fn(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { g_apc3_sum = a + b + c; g_apc3_seq = InterlockedIncrement(&g_seq); }

typedef LONG (NTAPI *NTQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *NTQAT)(HANDLE, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef LONG (NTAPI *NTQATX)(HANDLE, HANDLE, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef LONG (NTAPI *NTARO)(HANDLE *, PVOID, ULONG);
typedef struct { LONG ExitStatus; PVOID Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, ParentPid; } PBI;

static FARPROC sym(const char *dll, const char *fn) { HMODULE m = GetModuleHandleA(dll); return m ? GetProcAddress(m, fn) : NULL; }

static BOOL spawn(PROCESS_INFORMATION *pi, const char *args, DWORD flags, BOOL inherit, STARTUPINFOEXA *six)
{
    STARTUPINFOEXA local;
    STARTUPINFOEXA *s = six ? six : &local;
    char cmd[MAX_PATH + 256];
    if (!six) memset(&local, 0, sizeof local);
    s->StartupInfo.cb = s->lpAttributeList ? sizeof *s : sizeof s->StartupInfo;
    if (s->lpAttributeList) flags |= EXTENDED_STARTUPINFO_PRESENT;
    if (!(flags & (CREATE_NO_WINDOW | CREATE_NEW_CONSOLE))) flags |= DETACHED_PROCESS;
    snprintf(cmd, sizeof cmd, "\"%s\" --role %s", g_exe, args);
    memset(pi, 0, sizeof *pi);
    return CreateProcessA(NULL, cmd, NULL, NULL, inherit, flags, NULL, NULL, &s->StartupInfo, pi);
}
static DWORD finish(PROCESS_INFORMATION *pi, DWORD ms)
{
    DWORD c = 0xDEAD;
    if (WaitForSingleObject(pi->hProcess, ms) != WAIT_OBJECT_0) TerminateProcess(pi->hProcess, 0xDEAD), WaitForSingleObject(pi->hProcess, 2000);
    GetExitCodeProcess(pi->hProcess, &c);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
    return c;
}
static LPPROC_THREAD_ATTRIBUTE_LIST attrs(DWORD_PTR attr, void *v, SIZE_T n)
{
    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
    if (!al || !InitializeProcThreadAttributeList(al, 1, 0, &sz) || !UpdateProcThreadAttribute(al, 0, attr, v, n, NULL, NULL)) return NULL;
    return al;
}
static void attrs_free(LPPROC_THREAD_ATTRIBUTE_LIST al) { if (al) { DeleteProcThreadAttributeList(al); HeapFree(GetProcessHeap(), 0, al); } }

/* ---- child roles ---- */
static int role(int argc, char **argv)
{
    const char *r = argv[0];
    LONG main_seq = InterlockedIncrement(&g_seq);
    if (!strcmp(r, "sleep")) { Sleep(8000); return 0; }
    if (!strcmp(r, "exit")) return (int)strtoul(argc > 1 ? argv[1] : "0", NULL, 16);
    if (!strcmp(r, "apc"))   /* tls 1, apc 2, apc3 3, main 4 */
        return (int)(TAG | g_tls_seq << 12 | g_apc_seq << 8 | g_apc3_seq << 4 | main_seq | (g_apc_arg == 0x5A5A ? 0x10000u : 0) |
                     (g_apc3_sum == 6 ? 0x20000u : 0));
    if (!strcmp(r, "con")) {
        SetLastError(0);
        BOOL set = SetConsoleCP(65001);
        DWORD e = GetLastError();
        return (int)(TAG | (GetConsoleCP() ? 1u : 0u) | (GetConsoleOutputCP() ? 2u : 0u) | (set ? 4u : 0u) | (e & 0xFFFF) << 8);
    }
    if (!strcmp(r, "ppid")) {
        NTQIP q = (NTQIP)(void *)sym("ntdll.dll", "NtQueryInformationProcess");
        PBI b; memset(&b, 0, sizeof b);
        if (!q || q(GetCurrentProcess(), 0, &b, sizeof b, NULL)) return (int)(TAG | 3);
        return (int)(TAG | (b.ParentPid == strtoul(argv[1], NULL, 16) ? 1 : 2));
    }
    if (!strcmp(r, "dbgwait")) {   /* ready event, then wait for the attach and the detach */
        HANDLE ev = (HANDLE)(ULONG_PTR)strtoul(argv[1], NULL, 16);
        DWORD i, att = 0, det = 0;
        SetEvent(ev);
        for (i = 0; i < 500 && !(att = IsDebuggerPresent() ? 1 : 0); i++) Sleep(10);
        for (i = 0; i < 500 && !(det = IsDebuggerPresent() ? 0 : 1); i++) Sleep(10);
        return (int)(TAG | att | det << 1);
    }
    if (!strcmp(r, "brk")) {   /* spawn a suspended grandchild with <flags>: created, in <job> */
        PROCESS_INFORMATION g;
        BOOL in = FALSE;
        if (!spawn(&g, "exit 0", CREATE_SUSPENDED | (DWORD)strtoul(argv[1], NULL, 16), FALSE, NULL)) return (int)(TAG | (GetLastError() & 0xFFFF) << 12);
        IsProcessInJob(g.hProcess, (HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 16), &in);
        TerminateProcess(g.hProcess, 0);
        finish(&g, 5000);
        return (int)(TAG | 0x100 | (in ? 1 : 0));
    }
    if (!strcmp(r, "pbrk")) {   /* spawn a suspended grandchild whose PARENT_PROCESS is <process>: in <job> */
        HANDLE par = (HANDLE)(ULONG_PTR)strtoul(argv[1], NULL, 16);
        STARTUPINFOEXA six;
        PROCESS_INFORMATION g;
        BOOL in = FALSE, ok;
        memset(&six, 0, sizeof six);
        six.lpAttributeList = attrs(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &par, sizeof par);
        ok = six.lpAttributeList && spawn(&g, "exit 0", CREATE_SUSPENDED, FALSE, &six);
        DWORD e = GetLastError();
        attrs_free(six.lpAttributeList);
        if (!ok) return (int)(TAG | (e & 0xFFFF) << 12);
        IsProcessInJob(g.hProcess, (HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 16), &in);
        TerminateProcess(g.hProcess, 0);
        finish(&g, 5000);
        return (int)(TAG | 0x100 | (in ? 1 : 0));
    }
    return 0xBAD;
}

/* ---- tests ---- */
static void test_handle_list(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h = CreateEventW(&sa, TRUE, FALSE, NULL), l[2] = { h, h };
    STARTUPINFOEXA six; memset(&six, 0, sizeof six);
    PROCESS_INFORMATION pi;
    six.lpAttributeList = attrs(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, l, sizeof l);
    CHECK(six.lpAttributeList != NULL, "HANDLE_LIST attribute");
    SetLastError(0xdeadbeef);
    CHECK(!spawn(&pi, "exit 0", 0, TRUE, &six) && GetLastError() == ERROR_INVALID_PARAMETER, "a handle twice in HANDLE_LIST");
    attrs_free(six.lpAttributeList);
    six.lpAttributeList = attrs(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, l, sizeof l[0]);
    CHECK(spawn(&pi, "exit 0", 0, TRUE, &six) && finish(&pi, 10000) == 0, "the handle once");
    attrs_free(six.lpAttributeList);
    CloseHandle(h);
}

static void test_console(void)
{
    PROCESS_INFORMATION pi;
    DWORD c;
    CHECK(spawn(&pi, "con", DETACHED_PROCESS, FALSE, NULL), "detached");
    c = finish(&pi, 10000);
    CHECK(c == (TAG | ERROR_INVALID_HANDLE << 8), "DETACHED_PROCESS: no code pages, SetConsoleCP fails: 0x%lx", c);
    CHECK(spawn(&pi, "con", CREATE_NO_WINDOW, FALSE, NULL), "no window");
    c = finish(&pi, 10000);
    CHECK(c == (TAG | 7), "CREATE_NO_WINDOW: a console: 0x%lx", c);
}

static void test_parent_attr(void)
{
    PROCESS_INFORMATION p, k;
    STARTUPINFOEXA six;
    char args[32];
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!spawn(&p, "sleep", 0, FALSE, NULL)) { CHECK(0, "parent spawn"); return; }
    memset(&six, 0, sizeof six);
    six.lpAttributeList = attrs(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &p.hProcess, sizeof p.hProcess);
    snprintf(args, sizeof args, "ppid %lx", p.dwProcessId);
    CHECK(spawn(&k, args, 0, FALSE, &six), "child with PARENT_PROCESS");
    if (k.hProcess) { DWORD c = finish(&k, 10000); CHECK(c == (TAG | 1), "InheritedFromUniqueProcessId is the attribute's: 0x%lx", c); }
    attrs_free(six.lpAttributeList);
    six.lpAttributeList = attrs(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &ev, sizeof ev);
    SetLastError(0xdeadbeef);
    CHECK(!spawn(&k, "exit 0", 0, FALSE, &six) && GetLastError() == ERROR_INVALID_HANDLE, "an event as the parent");
    attrs_free(six.lpAttributeList);
    TerminateProcess(p.hProcess, 1);
    finish(&p, 5000);
    CloseHandle(ev);
}

static void test_early_apc(void)
{
    ULONG_PTR me = (ULONG_PTR)GetModuleHandleA(NULL);
    NTQAT nqat = (NTQAT)(void *)sym("ntdll.dll", "NtQueueApcThread");
    PROCESS_INFORMATION pi;
    HANDLE weak = NULL;
    DWORD c;
    if (!spawn(&pi, "apc", CREATE_SUSPENDED, FALSE, NULL)) { CHECK(0, "suspended spawn"); return; }
    /* same image, same base (no ASLR relocation between two runs of this exe under Titania or Windows) */
    CHECK(QueueUserAPC((PAPCFUNC)apc_fn, pi.hThread, 0x5A5A), "early-bird QueueUserAPC");
    CHECK(nqat && nqat(pi.hThread, (PVOID)apc3_fn, 1, 2, 3) == 0, "early-bird NtQueueApcThread");
    DuplicateHandle(GetCurrentProcess(), pi.hThread, GetCurrentProcess(), &weak, SYNCHRONIZE, FALSE, 0);
    SetLastError(0xdeadbeef);
    CHECK(!QueueUserAPC((PAPCFUNC)apc_fn, weak, 1) && GetLastError() == ERROR_ACCESS_DENIED, "no THREAD_SET_CONTEXT");
    CloseHandle(weak);
    SetLastError(0xdeadbeef);
    CHECK(!QueueUserAPC((PAPCFUNC)apc_fn, (HANDLE)(ULONG_PTR)0x0FFFFFF0, 1) && GetLastError() == ERROR_INVALID_HANDLE, "bogus handle");
    ResumeThread(pi.hThread);
    c = finish(&pi, 10000);
    CHECK(c == (TAG | 0x30000 | 0x1234), "TLS callback, the APCs in order, then main: 0x%lx", c);
    (void)me;
}
/* NtQueueApcThreadEx with a reserve object on a suspended child (bug: the APC carried a pointer into the parent's heap,
 * the child called it and crashed, the reserve stayed busy). Windows runs it early-bird; Titania refuses it
 * (STATUS_NOT_SUPPORTED). Either way the child runs cleanly and the reserve is free again afterwards. */
static void test_early_apc_reserve(void)
{
    NTQATX qx = (NTQATX)(void *)sym("ntdll.dll", "NtQueueApcThreadEx");
    NTARO aro = (NTARO)(void *)sym("ntdll.dll", "NtAllocateReserveObject");
    PROCESS_INFORMATION pi;
    HANDLE res = NULL;
    LONG st;
    DWORD c;
    if (!qx || !aro || aro(&res, NULL, 0 /* UserApc */)) { CHECK(0, "reserve object"); return; }
    if (!spawn(&pi, "apc", CREATE_SUSPENDED, FALSE, NULL)) { CHECK(0, "suspended spawn"); CloseHandle(res); return; }
    st = qx(pi.hThread, res, (PVOID)apc3_fn, 1, 2, 3);
    CHECK(st == 0 || st == (LONG)0xC00000BB /* STATUS_NOT_SUPPORTED */, "reserve APC on a suspended child: 0x%lx", (unsigned long)st);
    ResumeThread(pi.hThread);
    c = finish(&pi, 10000);
    if (st == 0) CHECK(c == (TAG | 0x20000 | 0x1023), "TLS callback, the reserve APC, then main: 0x%lx", c);
    else CHECK(c == (TAG | 0x1002), "no APC ran in the child, no crash: 0x%lx", c);
    g_apc3_sum = 0;
    st = qx(GetCurrentThread(), res, (PVOID)apc3_fn, 4, 5, 6);
    CHECK(st == 0, "the reserve is free again: 0x%lx", (unsigned long)st);
    if (!st) SleepEx(0, TRUE);
    CHECK(g_apc3_sum == 15, "the local reserve APC ran: %lu", (unsigned long)g_apc3_sum);
    CloseHandle(res);
}

static void test_debug_stop(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ready = CreateEventW(&sa, TRUE, FALSE, NULL);
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    char args[32];
    int i, bp = 0;
    snprintf(args, sizeof args, "dbgwait %lx", (unsigned long)(ULONG_PTR)ready);
    if (!spawn(&pi, args, 0, TRUE, NULL)) { CHECK(0, "dbgwait spawn"); return; }
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "ready");
    CHECK(DebugActiveProcess(pi.dwProcessId), "attach");
    for (i = 0; i < 200 && !bp && WaitForDebugEvent(&ev, 5000); i++) {
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) bp = 1;
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    CHECK(bp, "break-in");
    /* stop right after the break-in, the break-in thread's exit event unread (bug: the debuggee read the closed port as a
     * dead debugger and ended with STATUS_DEBUGGER_INACTIVE) */
    CHECK(DebugActiveProcessStop(pi.dwProcessId), "stop");
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcessStop(pi.dwProcessId) && GetLastError() == ERROR_ACCESS_DENIED, "stop again");
    DWORD c = finish(&pi, 10000);
    CHECK((c & 0xFFFF0002u) == (TAG | 2), "debuggee lives on and sees the detach: 0x%lx", c);
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcessStop(GetCurrentProcessId()) && GetLastError() == ERROR_ACCESS_DENIED, "stop on a process not debugged");
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcessStop(0xFFFFFFF0u) && GetLastError() == ERROR_INVALID_PARAMETER, "stop on no process");
    CloseHandle(ready);
}

static HANDLE job(DWORD limit, DWORD active, HANDLE *port)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp;
    HANDLE j = CreateJobObjectW(NULL, NULL);
    memset(&li, 0, sizeof li);
    li.BasicLimitInformation.LimitFlags = limit;
    li.BasicLimitInformation.ActiveProcessLimit = active;
    if (limit) CHECK(SetInformationJobObject(j, JobObjectExtendedLimitInformation, &li, sizeof li), "job limits");
    if (port) {
        *port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        acp.CompletionKey = (PVOID)0x77; acp.CompletionPort = *port;
        CHECK(SetInformationJobObject(j, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp), "job port");
    }
    SetHandleInformation(j, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    return j;
}
static DWORD brk(DWORD limit, DWORD flags)
{
    HANDLE j = job(limit, 0, NULL);
    PROCESS_INFORMATION pi;
    char args[64];
    DWORD c = 0;
    snprintf(args, sizeof args, "brk %lx %lx", (unsigned long)flags, (unsigned long)(ULONG_PTR)j);
    if (spawn(&pi, args, CREATE_SUSPENDED, TRUE, NULL)) {
        CHECK(AssignProcessToJobObject(j, pi.hProcess), "assign");
        ResumeThread(pi.hThread);
        c = finish(&pi, 10000);
    }
    CloseHandle(j);
    return c;
}
static void test_jobs(void)
{
    DWORD c, msg, n = 0, seen3 = 0;
    ULONG_PTR key;
    LPOVERLAPPED ov;
    HANDLE port, j;
    PROCESS_INFORMATION pi;
    c = brk(0, CREATE_BREAKAWAY_FROM_JOB);
    CHECK(c == (TAG | ERROR_ACCESS_DENIED << 12), "breakaway without BREAKAWAY_OK: 0x%lx", c);
    c = brk(JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0);
    CHECK(c == (TAG | 0x101), "a member's child is in the job: 0x%lx", c);
    c = brk(JOB_OBJECT_LIMIT_BREAKAWAY_OK, CREATE_BREAKAWAY_FROM_JOB);
    CHECK(c == (TAG | 0x100), "broke away: 0x%lx", c);
    c = brk(JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);
    CHECK(c == (TAG | 0x100), "silent breakaway: 0x%lx", c);
    /* ActiveProcessLimit 1: the member's child is refused, the job's port hears ACTIVE_PROCESS_LIMIT */
    j = job(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1, &port);
    if (spawn(&pi, "brk 0 0", CREATE_SUSPENDED, FALSE, NULL)) {
        CHECK(AssignProcessToJobObject(j, pi.hProcess), "assign");
        ResumeThread(pi.hThread);
        c = finish(&pi, 10000);
        CHECK(c == (TAG | 1816u << 12), "ERROR_NOT_ENOUGH_QUOTA: 0x%lx", c);
    }
    while (n++ < 8 && GetQueuedCompletionStatus(port, &msg, &key, &ov, 1000)) {
        if (msg == JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT) seen3 = key == 0x77 && !ov;
        if (msg == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) break;
    }
    CHECK(seen3, "JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT");
    CloseHandle(port);
    CloseHandle(j);
}
/* a member's child whose PARENT_PROCESS is another member of the job: Windows puts it in its parent's jobs, so it stays in
 * the job (bug: the job's holder took only the sender's own children, this one left the job) */
static void test_job_parent_attr(void)
{
    HANDLE j = job(0, 0, NULL);
    PROCESS_INFORMATION s, b;
    char args[64];
    DWORD c;
    if (!spawn(&s, "sleep", CREATE_SUSPENDED, FALSE, NULL)) { CHECK(0, "sibling spawn"); CloseHandle(j); return; }
    CHECK(AssignProcessToJobObject(j, s.hProcess), "assign sibling");
    ResumeThread(s.hThread);
    SetHandleInformation(s.hProcess, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    snprintf(args, sizeof args, "pbrk %lx %lx", (unsigned long)(ULONG_PTR)s.hProcess, (unsigned long)(ULONG_PTR)j);
    if (spawn(&b, args, CREATE_SUSPENDED, TRUE, NULL)) {
        CHECK(AssignProcessToJobObject(j, b.hProcess), "assign");
        ResumeThread(b.hThread);
        c = finish(&b, 10000);
        CHECK(c == (TAG | 0x101), "PARENT_PROCESS is a member: the child is in the job: 0x%lx", c);
    }
    TerminateProcess(s.hProcess, 0);
    finish(&s, 5000);
    CloseHandle(j);
}

static void imp_case(const char *what, DWORD sqos, BOOL before_ok, DWORD level)
{
    WCHAR nm[96];
    HANDLE s, c, t;
    char b[8];
    DWORD n = 0, lvl = 0xFF, rl;
    swprintf(nm, 96, L"\\\\.\\pipe\\tt_w1004_%lu_%lx", GetCurrentProcessId(), sqos);
    s = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 512, 512, 0, NULL);
    c = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, sqos, NULL);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "%s: pipe", what);
    SetLastError(0xdeadbeef);
    BOOL ok = ImpersonateNamedPipeClient(s);
    if (ok) RevertToSelf();
    CHECK(before_ok ? ok : !ok && GetLastError() == ERROR_CANNOT_IMPERSONATE, "%s: before a read", what);
    CHECK(WriteFile(c, "id", 2, &n, NULL) && ReadFile(s, b, sizeof b, &n, NULL) && n == 2, "%s: data", what);
    CHECK(ImpersonateNamedPipeClient(s), "%s: impersonate", what);
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t), "%s: token", what);
    CHECK(GetTokenInformation(t, TokenImpersonationLevel, &lvl, sizeof lvl, &rl) && lvl == level, "%s: level %lu", what, lvl);
    CloseHandle(t);
    RevertToSelf();
    CloseHandle(c); CloseHandle(s);
}

int main(int argc, char **argv)
{
    GetModuleFileNameA(NULL, g_exe, sizeof g_exe);
    if (argc >= 3 && !strcmp(argv[1], "--role")) return role(argc - 2, argv + 2);
    test_handle_list();
    test_console();
    test_parent_attr();
    test_early_apc();
    test_early_apc_reserve();
    test_debug_stop();
    test_jobs();
    test_job_parent_attr();
    imp_case("default (dynamic)", 0, FALSE, SecurityImpersonation);
    imp_case("identification (static)", SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, TRUE, SecurityIdentification);
    imp_case("identification (dynamic)", SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING, FALSE, SecurityIdentification);
    imp_case("impersonation (static)", SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, TRUE, SecurityImpersonation);
    if (g_fail) { printf("WAVE_1004 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1004 OK\n");
    return 0;
}
