/* Wave 1440: the service control manager does what it reports. Each part is a run of its own (run_tests.sh: a fresh
 * prefix; "Z:<dir>" is a directory for the services' logs):
 *   disk    <prefix>/services is a full file system: CreateService, ChangeServiceConfig(2), SetServiceObjectSecurity fail
 *           with ERROR_DISK_FULL and change nothing, starting and stopping still works; disk2: a second process agrees
 *   config  what ChangeServiceConfig2 accepts is what the query returns
 *   race    one name, two callers: one CreateService (one StartService) succeeds
 *   actions the failure actions run
 *   wait    waiting costs no wake-ups and misses nothing, also when the service process is killed
 *   held    a stopped process holds the locks; stopped a service process that does not answer
 *   up/down a service stays up while the next program is still loading
 *   quiet   services.exe and a watching program use no CPU time once things have happened; quiet2: in the next session
 *   old, early, last: failures of the last session, of a session's first moments, and actions at a session's end
 *   look    a service that stops and ends between two steps of who looks at it has not crashed
 *   undo    a change that cannot be completed is taken back, the registry's part too
 *   list    a list of services (of a group) read in pieces, and by net, sc, tasklist and WMI, while services come and go
 *   parent  PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: the child has the token of the process it names, not its session, nor our jobs
 *   expand  a command line with %variables% runs, expanded with the system's environment, not the caller's
 *   linger  a service process that stays after SERVICE_STOPPED ends with the session
 *   pending the error of a control for a service that starts or stops
 *   deleted a service marked for deletion stays until it has stopped and no process has a handle to it
 *   tasks   a task's program: its session, by its principal, and its job; stays: the session lasts as long as such a program runs
 * Windows data: RUN2-ANSWERS.md (10.0.26100.34034): two CreateService calls with one name: exactly one succeeds, the other
 * is 1073; full volume: writes and RegSetValueEx fail with 112. run9 sweep130 q1440.service.*: display names, exit codes
 * and checkpoints (at the checks). run14 sweep141 (question 133): sessions and jobs of tasks and of a
 * service's children. Everything else here is from Microsoft's documentation (named at the check) and not recorded on Windows. */
#include <windows.h>
#include <winsvc.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <wtsapi32.h>
#include "linux_id.h"
#define COBJMACROS
#include <wbemcli.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; printf("FAIL line %d: %s (error %lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
/* a call that must fail with this error */
#define FAILS(call, want) do { SetLastError(0xdeadbeef); BOOL ok_ = (call) != 0; DWORD g_ = GetLastError(); \
    if (ok_ || g_ != (want)) { fails++; printf("FAIL line %d: %s: %s, error %lu, not %lu\n", __LINE__, #call, ok_ ? "succeeded" : "failed", g_, (DWORD)(want)); fflush(stdout); } } while (0)

static WCHAR self[MAX_PATH], dir[MAX_PATH];
static SC_HANDLE scm;

/* ends the test when a call hangs */
static DWORD WINAPI watchdog(void *ms) { Sleep((DWORD)(ULONG_PTR)ms); printf("FAIL: a call hangs\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 9); return 0; }
static void limit(DWORD ms) { CloseHandle(CreateThread(NULL, 0, watchdog, (void *)(ULONG_PTR)ms, 0, NULL)); }

/* ---- the service: "self" svc <what> <dir>; every start appends "<tick> <argc> <length of argv[1]>" to <dir>\<name>.log */
static SERVICE_STATUS_HANDLE sh;
static HANDLE stop_ev;
static const WCHAR *what;
static BOOL starts(const WCHAR *name, int n);
static void report(DWORD state, DWORD exit)
{
    SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0, exit, 0, 0, 0 };
    SetServiceStatus(sh, &s);
}
static DWORD WINAPI stop_later(void *p) { (void)p; Sleep(200); SetEvent(stop_ev); return 0; }
static DWORD WINAPI handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (!wcsncmp(what, L"as", 2)) return NO_ERROR;
    if (code == SERVICE_CONTROL_STOP) { report(SERVICE_STOP_PENDING, 0); SetEvent(stop_ev); }
    if (code == 200) Sleep(5000);
    if (code == 201) { CloseHandle(CreateThread(NULL, 0, stop_later, NULL, 0, NULL)); }
    return NO_ERROR;
}
static int log_lines(const WCHAR *name, ULONGLONG *ticks, int max, char *last)
{
    WCHAR p[MAX_PATH]; char l[8192]; int n = 0;
    swprintf(p, MAX_PATH, L"%ls\\%ls.log", dir, name);
    FILE *f = _wfopen(p, L"r");
    if (!f) return 0;
    while (fgets(l, sizeof l, f)) { if (n < max && ticks) ticks[n] = _strtoui64(l, NULL, 10); if (last) strcpy(last, l); n++; }
    fclose(f);
    return n;
}
static void log_line(const WCHAR *name, const char *text)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\%ls.log", dir, name);
    FILE *f = _wfopen(p, L"a");
    if (f) { fprintf(f, "%s\n", text); fclose(f); }
}
static void failsleep(void)   /* a program that stays */
{
    WCHAR cmd[3 * MAX_PATH]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" failsleep %ls sleep-%ls", self, dir, what);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "failsleep");
}
static DWORD process(const WCHAR *exe, DWORD *parent);
static DWORD token_dword(TOKEN_INFORMATION_CLASS c)
{
    HANDLE t; DWORD v = 99, n;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return 98;
    GetTokenInformation(t, c, &v, sizeof v, &n);
    CloseHandle(t);
    return v;
}
static DWORD integrity(void)
{
    HANDLE t; BYTE b[128]; DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) || !GetTokenInformation(t, TokenIntegrityLevel, b, sizeof b, &n)) return 0;
    CloseHandle(t);
    return *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL *)b)->Label.Sid, 0);
}
static DWORD privileges(void)
{
    HANDLE t; BYTE b[1024] = { 0 }; DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return 0;
    GetTokenInformation(t, TokenPrivileges, b, sizeof b, &n);
    CloseHandle(t);
    return ((TOKEN_PRIVILEGES *)b)->PrivilegeCount;
}
/* a program that writes down where it runs; "TfsSessMutex" is the session 1 test program's */
static int where(const WCHAR *log)
{
    char t[256]; DWORD id = 99, n; WCHAR *w = NULL; USEROBJECTFLAGS f = { 0 }; BOOL job = 9;
    IsProcessInJob(GetCurrentProcess(), NULL, &job);
    ProcessIdToSessionId(GetCurrentProcessId(), &id);
    BOOL q = WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionId, &w, &n);
    GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, &f, sizeof f, &n);
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, L"TfsSessMutex"), g = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\TfsSessMutexG");
    HWND h = CreateWindowExW(0, L"STATIC", L"where", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    sprintf(t, "session=%lu wts=%lu token=%lu visible=%d local=%d global=%d window=%d elevated=%lu il=%lu privs=%lu job=%d class=%lx", id, q ? *(DWORD *)w : 99, token_dword(TokenSessionId),
            (f.dwFlags & WSF_VISIBLE) != 0, m != NULL, g != NULL, h && IsWindowVisible(h), token_dword(TokenElevation), integrity(), privileges(), job, GetPriorityClass(GetCurrentProcess()));
    log_line(log, t);
    return 0;
}
static DWORD where_flags;
/* the program "where", with a parent (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS) and a token, both optional */
static BOOL start_where(const WCHAR *log, HANDLE parent, HANDLE tok)
{
    WCHAR cmd[3 * MAX_PATH]; BYTE al[256]; SIZE_T cb = sizeof al;
    STARTUPINFOEXW si = { { sizeof si } }; PROCESS_INFORMATION pi;
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" where %ls %ls", self, dir, log);
    si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)al;
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &cb)) return FALSE;
    if (parent && !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent, sizeof parent, NULL, NULL)) return FALSE;
    BOOL ok = tok ? CreateProcessAsUserW(tok, NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | where_flags, NULL, NULL, &si.StartupInfo, &pi)
                  : CreateProcessW(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | where_flags, NULL, NULL, &si.StartupInfo, &pi);
    if (!ok) return FALSE;
    WaitForSingleObject(pi.hProcess, 30000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return TRUE;
}
/* "kid": "where", then its child, "where" too, that outlives it. "family", a task's program: "where", then a kid, a child that
 * asks to break away and one in a job of this program's */
static BOOL relative(const WCHAR *mode, const WCHAR *log, const WCHAR *suffix, DWORD flags, HANDLE job)
{
    WCHAR cmd[3 * MAX_PATH]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; BOOL in = FALSE;
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" %ls %ls %ls-%ls", self, mode, dir, log, suffix);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, flags | (job ? CREATE_SUSPENDED : 0), NULL, NULL, &si, &pi)) return FALSE;
    BOOL ok = !job || (AssignProcessToJobObject(job, pi.hProcess) && IsProcessInJob(pi.hProcess, job, &in) && in);
    if (job) ResumeThread(pi.hThread);
    if (wcscmp(suffix, L"grandchild")) WaitForSingleObject(pi.hProcess, 30000);
    return ok;
}
static int family(const WCHAR *log)
{
    char t[MAX_PATH + 64]; PROCESSENTRY32W e = { sizeof e }; DWORD parent = 0, err;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    for (BOOL ok = Process32FirstW(s, &e); ok; ok = Process32NextW(s, &e)) if (e.th32ProcessID == GetCurrentProcessId()) parent = e.th32ParentProcessID;
    for (BOOL ok = Process32FirstW(s, &e); ok && e.th32ProcessID != parent; ok = Process32NextW(s, &e)) ;
    where(log);
    BOOL kid = relative(L"kid", log, L"child", 0, NULL), away = relative(L"where", log, L"away", CREATE_BREAKAWAY_FROM_JOB, NULL);
    err = away ? 0 : GetLastError();
    BOOL own = relative(L"where", log, L"own", 0, CreateJobObjectW(NULL, NULL));
    WCHAR l[64];
    swprintf(l, 64, L"%ls-done", log);
    sprintf(t, "kid=%d away=%d error=%lu own=%d parent=%ls", kid, away, err, own, e.szExeFile);
    log_line(l, t);
    return 0;
}
/* a job's program limit and its denial to break away are for its members' children: not for one with explorer.exe as the parent
 * (Win11 26100, question 133: in no job). This program is in a job with ActiveProcessLimit 1 */
static int outsider(const WCHAR *log)
{
    char t[64]; WCHAR l[64]; HANDLE ex = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, process(L"explorer.exe", NULL));
    DWORD own = start_where(L"over-the-limit", NULL, NULL) ? 0 : GetLastError(), e[2] = { 0, 0 };
    for (int i = 0; i < 2; i++, where_flags = CREATE_BREAKAWAY_FROM_JOB) {
        swprintf(l, 64, L"%ls%d", log, i);
        if (!start_where(l, ex, NULL)) e[i] = GetLastError();
    }
    where_flags = 0;
    swprintf(l, 64, L"%ls-done", log);
    sprintf(t, "own=%lu other=%lu away=%lu", own, e[0], e[1]);
    log_line(l, t);
    return 0;
}
static HANDLE limited(void)
{
    JOBOBJECT_BASIC_LIMIT_INFORMATION lim = { .LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS, .ActiveProcessLimit = 1 };
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &lim, sizeof lim), "a limit");
    return job;
}
static void WINAPI service_main(DWORD argc, WCHAR **argv)
{
    char t[128];
    sh = RegisterServiceCtrlHandlerExW(argv[0], handler, NULL);
    stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sprintf(t, "%llu %lu %d %d", GetTickCount64(), argc, argc > 1 ? (int)wcslen(argv[1]) : 0, argc > 1 && wcschr(argv[1], '\n') ? 1 : 0);
    log_line(argv[0], t);
    int run = log_lines(argv[0], NULL, 0, NULL);
    if (!wcsncmp(what, L"as", 2)) {   /* as<state><accepted controls>: stays there, whatever it is told */
        SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, what[2] - L'0', what[3] - L'0', 0, 0, 0, 20000 };
        SetServiceStatus(sh, &s);
        Sleep(20000);
    }
    if (!wcscmp(what, L"slow")) { report(SERVICE_START_PENDING, 0); starts(L"run", 1); }
    report(SERVICE_RUNNING, 0);
    if (!wcscmp(what, L"crash") || (!wcsncmp(what, L"crash", 5) && run < _wtoi(what + 5))) TerminateProcess(GetCurrentProcess(), 7);   /* crash<n>: the nth start stays up */
    if (!wcscmp(what, L"late") && run < 3) { Sleep(run == 1 ? 0 : 1300); TerminateProcess(GetCurrentProcess(), 7); }
    if (!wcscmp(what, L"paused")) { SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, SERVICE_PAUSED, SERVICE_ACCEPT_STOP, 5, 6, 1421, 778 }; SetServiceStatus(sh, &s); }
    if (!wcscmp(what, L"error") && run < 2) { report(SERVICE_STOPPED, ERROR_ACCESS_DENIED); return; }
    if (!wcsncmp(what, L"helper", 6)) failsleep();
    if (!wcscmp(what, L"parent")) {
        HANDLE ex = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, process(L"explorer.exe", NULL)), user = NULL, own = NULL, dup = NULL;
        BOOL ok = ex && start_where(L"svc-explorer", ex, NULL) && start_where(L"svc-plain", NULL, NULL) && WTSQueryUserToken(1, &user) &&
                  start_where(L"svc-user", NULL, user) && OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) &&
                  DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup) && start_where(L"svc-both", ex, dup);
        sprintf(t, "%d %lu", ok, ok ? 0 : GetLastError());
        log_line(L"svc-done", t);
    }
    if (!wcscmp(what, L"linger")) { sprintf(t, "%lu", linux_id(GetCurrentProcessId())); log_line(L"linger", t); }
    if (!wcscmp(what, L"helperstop")) { report(SERVICE_STOPPED, 0); return; }
    if (wcscmp(what, L"look") || run < 2) WaitForSingleObject(stop_ev, INFINITE);
    if (!wcscmp(what, L"look")) { if (run >= 2) starts(L"looking", 1); Sleep(run < 2 ? 100 : 200); }   /* the second time it stops on its own */
    if (!wcscmp(what, L"slow")) starts(L"end", 1);
    report(SERVICE_STOPPED, 0);
}

static SC_HANDLE make(const WCHAR *name, const WCHAR *how)
{
    WCHAR cmd[3 * MAX_PATH];
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svc %ls %ls", self, how, dir);
    SC_HANDLE h = CreateServiceW(scm, name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(h, "CreateService(%ls)", name);
    return h;
}
static SERVICE_STATUS_PROCESS query(SC_HANDLE h)
{
    SERVICE_STATUS_PROCESS s = { 0 }; DWORD n;
    CHECK(QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&s, sizeof s, &n), "query");
    return s;
}
static BOOL reach(SC_HANDLE h, DWORD state)
{
    for (int i = 0; i < 1000; i++) { if (query(h).dwCurrentState == state) return TRUE; Sleep(10); }
    return FALSE;
}
static void stop(SC_HANDLE h)
{
    SERVICE_STATUS s;
    CHECK(ControlService(h, SERVICE_CONTROL_STOP, &s) && reach(h, SERVICE_STOPPED), "stop");
}
static BOOL starts(const WCHAR *name, int n)
{
    for (int i = 0; i < 1500; i++) { if (log_lines(name, NULL, 0, NULL) >= n) return TRUE; Sleep(10); }
    return FALSE;
}
static BOOL reg_text(const WCHAR *svc, const WCHAR *value, WCHAR *out, DWORD cb)
{
    WCHAR k[256];
    swprintf(k, 256, L"SYSTEM\\CurrentControlSet\\Services\\%ls", svc);
    return !RegGetValueW(HKEY_LOCAL_MACHINE, k, value, RRF_RT_ANY, NULL, out, &cb);
}
static WCHAR *display(SC_HANDLE h)
{
    static BYTE b[8192]; DWORD n;
    CHECK(QueryServiceConfigW(h, (QUERY_SERVICE_CONFIGW *)b, sizeof b, &n), "config");
    return ((QUERY_SERVICE_CONFIGW *)b)->lpDisplayName;
}

static void shutdown_privilege(BOOL on)
{
    HANDLE t; TOKEN_PRIVILEGES p = { 1, { { { 0, 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t) && LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &p.Privileges[0].Luid) &&
          AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && !GetLastError(), "SeShutdownPrivilege");
    CloseHandle(t);
}

/* ---- a full disk ---- */
static void part_disk(BOOL second)
{
    WCHAR store[MAX_PATH], path[MAX_PATH], txt[256];
    GetEnvironmentVariableW(L"TITANIA_PREFIX", path, MAX_PATH);
    swprintf(store, MAX_PATH, L"Z:%ls\\services", path);
    if (second) {   /* the next program: what failed was not stored, what succeeded was */
        FAILS(OpenServiceW(scm, L"TfsFull", SERVICE_QUERY_CONFIG), ERROR_SERVICE_DOES_NOT_EXIST);
        SC_HANDLE h = OpenServiceW(scm, L"TfsOld", SERVICE_ALL_ACCESS), g = OpenServiceW(scm, L"TfsAfter", SERVICE_ALL_ACCESS);
        CHECK(h && !wcscmp(display(h), L"TfsOld"), "TfsOld");
        CHECK(g != NULL, "TfsAfter");
        return;
    }
    SC_HANDLE old = make(L"TfsOld", L"run");
    if (!old) return;
    static char junk[4096];
    memset(junk, 'x', sizeof junk);
    swprintf(path, MAX_PATH, L"%ls\\filler", store);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "filler");
    DWORD n = sizeof junk, w, pages = 0;
    while (n) { if (WriteFile(f, junk, n, &w, NULL) && w) { pages++; if (pages > 4096) break; } else n /= 2; }
    CHECK(pages && pages <= 4096, "the services directory is on a small file system of its own (%lu pages)", pages);

    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" svc run %ls", self, dir);
    FAILS(CreateServiceW(scm, L"TfsFull", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL), ERROR_DISK_FULL);
    FAILS(OpenServiceW(scm, L"TfsFull", SERVICE_QUERY_CONFIG), ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(!reg_text(L"TfsFull", L"ImagePath", txt, sizeof txt), "a key of the failed service is left");
    swprintf(path, MAX_PATH, L"%ls\\tfsfull*", store);
    WIN32_FIND_DATAW fd;
    HANDLE ff = FindFirstFileW(path, &fd);
    CHECK(ff == INVALID_HANDLE_VALUE, "left behind: %ls", fd.cFileName);

    FAILS(ChangeServiceConfigW(old, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"New name"), ERROR_DISK_FULL);
    CHECK(!wcscmp(display(old), L"TfsOld"), "display name %ls", display(old));
    CHECK(reg_text(L"TfsOld", L"DisplayName", txt, sizeof txt) && !wcscmp(txt, L"TfsOld"), "registry: %ls", txt);
    SERVICE_DESCRIPTIONW d = { (WCHAR *)L"text" };
    FAILS(ChangeServiceConfig2W(old, SERVICE_CONFIG_DESCRIPTION, &d), ERROR_DISK_FULL);
    PSECURITY_DESCRIPTOR sd;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL), "sddl");
    FAILS(SetServiceObjectSecurity(old, DACL_SECURITY_INFORMATION, sd), ERROR_DISK_FULL);

    /* the state is no part of the database: Windows' SCM keeps it in memory */
    CHECK(StartServiceW(old, 0, NULL), "start on a full disk");
    CHECK(reach(old, SERVICE_RUNNING), "state %lu", query(old).dwCurrentState);
    stop(old);
    CloseHandle(f);
    swprintf(path, MAX_PATH, L"%ls\\filler", store);
    CHECK(DeleteFileW(path), "filler");
    CHECK(make(L"TfsAfter", L"run"), "room again");
}

/* ---- what is accepted is stored ---- */
typedef struct { DWORD dwDataType, cbData; BYTE *pData; } trigger_item;
typedef struct { DWORD dwTriggerType, dwAction; GUID *subtype; DWORD n; trigger_item *items; } trigger;
typedef struct { DWORD n; trigger *t; BYTE *reserved; } trigger_info;
static void actions_round_trip(SC_HANDLE h)
{
    static BYTE b[65536]; DWORD n;
    SC_ACTION a[3] = { { SC_ACTION_RESTART, 60000 }, { SC_ACTION_RUN_COMMAND, 1 }, { SC_ACTION_REBOOT, 0xFFFFFFFE } };
    SERVICE_FAILURE_ACTIONSW w = { 86400, (WCHAR *)L"Gr\xfc\xdf" L"e", (WCHAR *)L"cmd /fail=%1%", 3, a }, *q = (SERVICE_FAILURE_ACTIONSW *)b;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &w), "set");
    FAILS(QueryServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, sizeof *q, &n), ERROR_INSUFFICIENT_BUFFER);
    CHECK(QueryServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, n, &n), "query with the size asked for");
    CHECK(q->dwResetPeriod == 86400 && q->cActions == 3 && q->lpsaActions && !memcmp(q->lpsaActions, a, sizeof a), "reset %lu, %lu actions", q->dwResetPeriod, q->cActions);
    CHECK(q->lpRebootMsg && !wcscmp(q->lpRebootMsg, w.lpRebootMsg) && q->lpCommand && !wcscmp(q->lpCommand, w.lpCommand), "texts");
    SERVICE_FAILURE_ACTIONSA *qa = (SERVICE_FAILURE_ACTIONSA *)b;
    CHECK(QueryServiceConfig2A(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, sizeof b, &n) && qa->lpCommand && !strcmp(qa->lpCommand, "cmd /fail=%1%") && qa->cActions == 3, "A query");
    /* SERVICE_FAILURE_ACTIONS page: a NULL text, array: unchanged; "": removed; 0 actions with an array: actions and reset period removed */
    SERVICE_FAILURE_ACTIONSW part = { 5, NULL, (WCHAR *)L"", 7, NULL };
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &part) && QueryServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, sizeof b, &n), "partly");
    CHECK(q->dwResetPeriod == 86400 && q->cActions == 3 && q->lpRebootMsg && !q->lpCommand, "reset %lu, %lu actions", q->dwResetPeriod, q->cActions);
    SERVICE_FAILURE_ACTIONSW none = { 5, NULL, NULL, 0, a };
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &none) && QueryServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, sizeof b, &n), "none");
    CHECK(!q->dwResetPeriod && !q->cActions && !q->lpsaActions && q->lpRebootMsg, "reset %lu, %lu actions", q->dwResetPeriod, q->cActions);
}
static void part_config(BOOL second)
{
    static BYTE b[65536]; DWORD n;
    if (second) {   /* another process: a standard service's changes are there too */
        SC_HANDLE h = OpenServiceW(scm, L"BITS", SERVICE_QUERY_CONFIG);
        SERVICE_FAILURE_ACTIONSW *q = (SERVICE_FAILURE_ACTIONSW *)b;
        CHECK(h && QueryServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, b, sizeof b, &n) && q->lpRebootMsg && !wcscmp(q->lpRebootMsg, L"Gr\xfc\xdf" L"e"), "BITS");
        return;
    }
    SC_HANDLE h = make(L"TfsCfg", L"run"), bits = OpenServiceW(scm, L"BITS", SERVICE_ALL_ACCESS);
    CHECK(bits != NULL, "BITS");
    if (!h || !bits) return;
    /* ChangeServiceConfig2 page: SC_ACTION_REBOOT needs SE_SHUTDOWN_NAME */
    SC_ACTION rb = { SC_ACTION_REBOOT, 0 };
    SERVICE_FAILURE_ACTIONSW fr = { 0, NULL, NULL, 1, &rb };
    shutdown_privilege(FALSE);
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fr), ERROR_ACCESS_DENIED);
    shutdown_privilege(TRUE);
    actions_round_trip(h);
    actions_round_trip(bits);
    SC_ACTION bad = { (SC_ACTION_TYPE)9, 0 };
    SERVICE_FAILURE_ACTIONSW fb = { 0, NULL, NULL, 1, &bad };
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fb), ERROR_INVALID_PARAMETER);

    /* triggers (SERVICE_TRIGGER_INFO): network endpoint with a pipe name, first IP address without data */
    GUID ep = { 0x1F81D131, 0x3FAC, 0x4537, { 0x9E, 0x0C, 0x7E, 0x7B, 0x0C, 0x2F, 0x4B, 0x55 } };
    trigger_item it = { 2 /* STRING */, 12, (BYTE *)L"tfs\0\0" };
    trigger t[2] = { { 6, 1, &ep, 1, &it }, { 2, 2, NULL, 0, NULL } };
    trigger_info ti = { 2, t, NULL }, *q = (trigger_info *)b;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, &ti), "triggers");
    FAILS(QueryServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, b, sizeof *q, &n), ERROR_INSUFFICIENT_BUFFER);
    CHECK(QueryServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, b, n, &n) && q->n == 2 && q->t, "%lu triggers", q->n);
    if (q->n == 2) {
        CHECK(q->t[0].dwTriggerType == 6 && q->t[0].dwAction == 1 && q->t[0].subtype && !memcmp(q->t[0].subtype, &ep, sizeof ep), "trigger 0");
        CHECK(q->t[0].n == 1 && q->t[0].items && q->t[0].items->cbData == 12 && q->t[0].items->dwDataType == 2 && !memcmp(q->t[0].items->pData, L"tfs\0\0", 12), "its data");
        CHECK(q->t[1].dwTriggerType == 2 && q->t[1].dwAction == 2 && !q->t[1].subtype && !q->t[1].n, "trigger 1");
    }
    ti.n = 0; ti.t = NULL;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, &ti) && QueryServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, b, sizeof b, &n) && !q->n, "removed");
    /* SERVICE_PREFERRED_NODE_INFO: node 0, then fDelete */
    struct { USHORT node; BOOLEAN del; } pn = { 0, FALSE }, *pq = (void *)b;
    CHECK(ChangeServiceConfig2W(h, 9, &pn), "node");
    b[0] = 0xcc;
    CHECK(QueryServiceConfig2W(h, 9, b, sizeof b, &n) && n == 4 && pq->node == 0, "node %u", pq->node);
    pn.del = TRUE;
    CHECK(ChangeServiceConfig2W(h, 9, &pn), "node removed");
    FAILS(QueryServiceConfig2W(h, 9, b, sizeof b, &n), ERROR_INVALID_PARAMETER);

    /* long texts and arguments (lines of the configuration were cut at 8 KB, of the arguments at 4 KB and at a line break) */
    WCHAR *big = calloc(9001, 2);
    for (int i = 0; i < 9000; i++) big[i] = L'a' + i % 26;
    SERVICE_DESCRIPTIONW d = { big }, *dq = (SERVICE_DESCRIPTIONW *)b;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_DESCRIPTION, &d) && QueryServiceConfig2W(h, SERVICE_CONFIG_DESCRIPTION, b, sizeof b, &n) && dq->lpDescription &&
          !wcscmp(dq->lpDescription, big), "a long description");
    CHECK(display(h) && !wcscmp(display(h), L"TfsCfg"), "the rest of the configuration");
    big[4000] = L'\n';
    const WCHAR *args[] = { big };
    char last[8192] = "";
    unsigned long long tick; DWORD argc = 0; int len = 0, nl = 0;
    CHECK(StartServiceW(h, 1, args) && reach(h, SERVICE_RUNNING), "start");
    log_lines(L"TfsCfg", NULL, 0, last);
    sscanf(last, "%llu %lu %d %d", &tick, &argc, &len, &nl);
    CHECK(argc == 2 && len == 9000 && nl == 1, "a long argument: %s", last);
    stop(h);

    /* display names, Windows 26100 run9 sweep130 (x64 = x86) q1440.service.CreateServiceW.*: another service's display name is
     * accepted (display_name_of_another_service, .other_case, ChangeServiceConfig.display_name_of_another: 1), another service's
     * name is not (display_name_is_a_service_name: 0/1078); service_name_is_a_display_name: 1 */
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"Tfs shown"), "display name");
    FAILS(CreateServiceW(scm, L"TfsDup", L"TFScfg", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL), ERROR_DUPLICATE_SERVICE_NAME);
    SetLastError(0xdeadbeef);
    SC_HANDLE dup = CreateServiceW(scm, L"TfsDup", L"tfs SHOWN", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
    DWORD le = GetLastError();
    CHECK(le == 0, "last error %lu after CreateServiceW (the rows: 0)", le);   /* (bug: 203, of a test hook that was not set) */
    CHECK(dup && !wcscmp(display(dup), L"tfs SHOWN"), "another service's display name");
    CHECK(make(L"Tfs shown", L"run"), "a display name as the service's name");
    SC_HANDLE o = make(L"TfsOther", L"run");
    FAILS(ChangeServiceConfigW(o, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"TFScfg"), ERROR_DUPLICATE_SERVICE_NAME);   /* (as CreateService; not recorded) */
    CHECK(!wcscmp(display(o), L"TfsOther"), "unchanged");
    CHECK(ChangeServiceConfigW(o, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"tfs shown 2") &&
          ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"tfs shown 2") && !wcscmp(display(h), L"tfs shown 2"), "changed to another service's display name");
    SetLastError(0xdeadbeef);
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"tfs shown 2"), "the same again");
    le = GetLastError();
    CHECK(le == 0xdeadbeef, "last error %lu after ChangeServiceConfigW (the row: kept)", le);   /* (bug: 203) */

    /* run9 sweep130 q1440.service.PAUSED.1421: SetServiceStatus(PAUSED, exit 5, specific 6, checkpoint 1421, hint 778) reads back 0, 0, 0, 0 */
    SC_HANDLE pa = make(L"TfsPaused", L"paused");
    CHECK(StartServiceW(pa, 0, NULL) && reach(pa, SERVICE_PAUSED), "paused");
    SERVICE_STATUS_PROCESS ps = query(pa);
    CHECK(!ps.dwWin32ExitCode && !ps.dwServiceSpecificExitCode && !ps.dwCheckPoint && !ps.dwWaitHint, "exit %lu, %lu, checkpoint %lu, hint %lu", ps.dwWin32ExitCode, ps.dwServiceSpecificExitCode, ps.dwCheckPoint, ps.dwWaitHint);
    stop(pa);
}

/* ---- two callers ---- */
static HANDLE go, done;
static const WCHAR *race_name;
static SC_HANDLE race_svc;
static volatile LONG next_side;
static DWORD race_err[2];
static DWORD WINAPI race_create(void *p)
{
    int me = (int)(INT_PTR)p;
    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"C:\\side%d.exe", me);
    WaitForSingleObject(go, INFINITE);
    SetLastError(0);
    SC_HANDLE h = CreateServiceW(scm, race_name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    race_err[me] = h ? 0 : GetLastError();
    if (h) CloseServiceHandle(h);
    return 0;
}
static DWORD WINAPI race_start(void *p)
{
    int me = (int)(INT_PTR)p;
    WaitForSingleObject(go, INFINITE);
    race_err[me] = StartServiceW(race_svc, 0, NULL) ? 0 : GetLastError();
    return 0;
}
static void two(DWORD (WINAPI *fn)(void *))
{
    HANDLE t[2];
    ResetEvent(go);
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, fn, (void *)(INT_PTR)i, 0, NULL);
    SetEvent(go);
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CloseHandle(t[0]); CloseHandle(t[1]);
}
static BOOL one_of(DWORD other) { return (!race_err[0] && race_err[1] == other) || (!race_err[1] && race_err[0] == other); }
static void remove_named(const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, DELETE);
    if (h) { DeleteService(h); CloseServiceHandle(h); }
}
/* the second process: creates each round's name when the round's event comes (names "Local\\TfsGo<n>") */
static int race_child(int rounds)
{
    int made = 0;
    for (int i = 0; i < rounds; i++) {
        WCHAR n[32]; char cmd[32];
        swprintf(n, 32, L"TfsX%d", i);
        WaitForSingleObject(go, INFINITE);
        SC_HANDLE h = CreateServiceW(scm, n, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\child.exe", NULL, NULL, NULL, NULL, NULL);
        if (h) made++;
        else if (GetLastError() != ERROR_SERVICE_EXISTS) made += 1000;
        if (h) CloseServiceHandle(h);
        (void)cmd;
        SetEvent(done);
    }
    return made;
}
static void part_race(void)
{
    int both = 0, odd = 0;
    WCHAR n[32];
    for (int i = 0; i < 40; i++) {
        swprintf(n, 32, L"TfsRace%d", i);
        race_name = n;
        two(race_create);
        if (!race_err[0] && !race_err[1]) both++;
        else if (!one_of(ERROR_SERVICE_EXISTS)) { odd++; printf("  round %d: %lu %lu\n", i, race_err[0], race_err[1]); }
        remove_named(n);
    }
    CHECK(!both && !odd, "CreateService, two threads: both succeeded in %d of 40 rounds, %d other results", both, odd);

    /* two processes */
    go = CreateEventW(NULL, FALSE, FALSE, L"TfsGo"); done = CreateEventW(NULL, FALSE, FALSE, L"TfsDone");
    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" racechild %ls", self, dir);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "child");
    WaitForSingleObject(done, 20000);   /* it is there */
    int mine = 0;
    for (int i = 0; i < 40; i++) {
        swprintf(n, 32, L"TfsX%d", i);
        SetEvent(go);
        SC_HANDLE h = CreateServiceW(scm, n, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\parent.exe", NULL, NULL, NULL, NULL, NULL);
        if (h) mine++;
        else if (GetLastError() != ERROR_SERVICE_EXISTS) mine += 1000;
        CHECK(WaitForSingleObject(done, 20000) == WAIT_OBJECT_0, "round %d", i);
        if (h) CloseServiceHandle(h);
    }
    DWORD theirs = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &theirs), "child's end");
    CHECK(mine + theirs == 40, "two processes, 40 names: %d and %lu created", mine, theirs);

    /* StartService page: ERROR_SERVICE_ALREADY_RUNNING; one process is made */
    race_svc = make(L"TfsStart", L"run");
    go = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; race_svc && i < 5; i++) {
        two(race_start);
        CHECK(one_of(ERROR_SERVICE_ALREADY_RUNNING), "StartService twice at once: %lu %lu", race_err[0], race_err[1]);
        CHECK(reach(race_svc, SERVICE_RUNNING), "running");
        stop(race_svc);
        CHECK(log_lines(L"TfsStart", NULL, 0, NULL) == i + 1, "%d service processes after %d starts", log_lines(L"TfsStart", NULL, 0, NULL), i + 1);
    }
}

/* ---- failure actions ---- */
static void set_actions(SC_HANDLE h, DWORD reset, const WCHAR *cmd, DWORD n, SC_ACTION *a)
{
    SERVICE_FAILURE_ACTIONSW f = { reset, NULL, (WCHAR *)cmd, n, a };
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &f), "failure actions");
}
static SC_HANDLE fence_svc;
static int fences;
/* a service of its own crashes and is restarted: every failure before it has been dealt with then */
static void fence(void)
{
    SC_ACTION a = { SC_ACTION_RESTART, 0 };
    WCHAR n[32];
    swprintf(n, 32, L"TfsFence%lu_%d", GetCurrentProcessId(), ++fences);   /* (new in every session) */
    fence_svc = make(n, L"crash2");
    set_actions(fence_svc, INFINITE, NULL, 1, &a);
    CHECK(StartServiceW(fence_svc, 0, NULL), "fence");
    CHECK(starts(n, 2), "a crashed service is restarted (fence)");
    CHECK(reach(fence_svc, SERVICE_RUNNING), "fence runs");
    stop(fence_svc);
}
static void part_actions(void)
{
    ULONGLONG t[8];
    char last[8192];
    WCHAR cmd[3 * MAX_PATH];
    /* the nth failure takes the nth action, after its delay; the command gets the number of failures */
    SC_HANDLE h = make(L"TfsCrash", L"crash");
    SC_ACTION a[3] = { { SC_ACTION_RESTART, 0 }, { SC_ACTION_RESTART, 600 }, { SC_ACTION_RUN_COMMAND, 0 } };
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" failcmd %ls /fail=%%1%%", self, dir);
    set_actions(h, INFINITE, cmd, 3, a);
    CHECK(StartServiceW(h, 0, NULL), "start");
    CHECK(starts(L"failcmd", 1), "the command ran");
    int n = log_lines(L"TfsCrash", t, 8, NULL);
    CHECK(n == 3, "%d starts, not 3", n);
    if (n == 3) { CHECK(t[2] - t[1] >= 600, "the second restart after %llu ms, not 600", t[2] - t[1]); printf("restarts after %llu and %llu ms\n", t[1] - t[0], t[2] - t[1]); }
    last[0] = 0; log_lines(L"failcmd", NULL, 0, last);
    CHECK(strstr(last, "/fail=3 admin=1"), "the command's line: %s", last);
    SERVICE_STATUS_PROCESS s = query(h);
    CHECK(s.dwCurrentState == SERVICE_STOPPED && s.dwWin32ExitCode == ERROR_PROCESS_ABORTED, "state %lu, error %lu", s.dwCurrentState, s.dwWin32ExitCode);

    /* the last action again and again; no reset (INFINITE) and a period of 0 (every failure is the first) */
    SC_ACTION once[2] = { { SC_ACTION_RESTART, 0 }, { SC_ACTION_NONE, 0 } };
    SC_HANDLE inf = make(L"TfsInf", L"crash"), zero = make(L"TfsZero", L"crash4"), late = make(L"TfsLate", L"late"), rep = make(L"TfsRep", L"crash4");
    set_actions(inf, INFINITE, NULL, 2, once);
    set_actions(zero, 0, NULL, 2, once);
    set_actions(late, 1, NULL, 2, once);   /* its second failure comes 1.3 s after the first */
    set_actions(rep, INFINITE, NULL, 1, once);
    CHECK(StartServiceW(late, 0, NULL) && StartServiceW(inf, 0, NULL) && StartServiceW(zero, 0, NULL) && StartServiceW(rep, 0, NULL), "start");
    CHECK(starts(L"TfsZero", 4), "reset period 0: %d starts, not 4", log_lines(L"TfsZero", NULL, 0, NULL));
    CHECK(starts(L"TfsRep", 4), "last action repeated: %d starts, not 4", log_lines(L"TfsRep", NULL, 0, NULL));
    CHECK(starts(L"TfsLate", 3), "failures further apart than the reset period: %d starts, not 3", log_lines(L"TfsLate", NULL, 0, NULL));

    /* SERVICE_STOPPED with an error counts only with the flag (SERVICE_FAILURE_ACTIONS_FLAG page) */
    SC_HANDLE e = make(L"TfsErr", L"error"), ef = make(L"TfsErrFlag", L"error");
    set_actions(e, INFINITE, NULL, 1, once);
    set_actions(ef, INFINITE, NULL, 1, once);
    SERVICE_FAILURE_ACTIONS_FLAG fl = { TRUE };
    CHECK(ChangeServiceConfig2W(ef, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &fl), "flag");
    CHECK(StartServiceW(e, 0, NULL) && StartServiceW(ef, 0, NULL), "start");
    CHECK(starts(L"TfsErrFlag", 2), "with the flag a stop with an error is a failure");

    /* a stop as asked is no failure; SC_ACTION_REBOOT leaves the computer and the services alone; a service without
     * actions stays down */
    SC_HANDLE ok = make(L"TfsStop", L"run"), boot = make(L"TfsBoot", L"crash"), no = make(L"TfsNone", L"crash");
    SC_ACTION rb = { SC_ACTION_REBOOT, 0 };
    shutdown_privilege(TRUE);
    set_actions(ok, INFINITE, NULL, 1, once);
    set_actions(boot, INFINITE, NULL, 1, &rb);
    CHECK(StartServiceW(ok, 0, NULL) && reach(ok, SERVICE_RUNNING), "start");
    stop(ok);
    CHECK(StartServiceW(boot, 0, NULL) && StartServiceW(no, 0, NULL), "start");
    CHECK(reach(boot, SERVICE_STOPPED) && reach(no, SERVICE_STOPPED), "crashed");
    fence();
    CHECK(log_lines(L"TfsInf", NULL, 0, NULL) == 2, "no reset: %d starts, not 2", log_lines(L"TfsInf", NULL, 0, NULL));
    CHECK(log_lines(L"TfsErr", NULL, 0, NULL) == 1, "without the flag: %d starts, not 1", log_lines(L"TfsErr", NULL, 0, NULL));
    CHECK(log_lines(L"TfsStop", NULL, 0, NULL) == 1, "stopped as asked: %d starts, not 1", log_lines(L"TfsStop", NULL, 0, NULL));
    CHECK(log_lines(L"TfsBoot", NULL, 0, NULL) == 1 && log_lines(L"TfsNone", NULL, 0, NULL) == 1, "reboot, none: starts");
    for (int i = 0; i < 4; i++) stop((SC_HANDLE[]){ zero, late, rep, ef }[i]);
}

/* ---- waiting ---- */
/* how often the threads of a process went to sleep so far (Linux' count); not counted: this thread and tt-kuser, the clock
 * of KUSER_SHARED_DATA, which ticks once a millisecond in every process whatever the program does */
static ULONGLONG sleeps(DWORD pid)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW fd; ULONGLONG sum = 0; char l[256];
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\*", linux_id(pid));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "/proc/%lu/task", pid);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.' || (DWORD)_wtoi(fd.cFileName) == linux_id(GetCurrentThreadId())) continue;
        swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%ls\\status", linux_id(pid), fd.cFileName);
        FILE *s = _wfopen(p, L"r");
        if (s && fgets(l, sizeof l, s) && !strncmp(l, "Name:\ttt-kuser", 14)) { fclose(s); continue; }
        while (s && fgets(l, sizeof l, s)) if (!strncmp(l, "voluntary_ctxt_switches:", 24)) sum += _strtoui64(l + 24, NULL, 10);
        if (s) fclose(s);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return sum;
}
/* SERVICE_NOTIFY_2W (mingw has the first version) */
typedef struct { DWORD dwVersion; void (CALLBACK *pfn)(void *); void *pContext; DWORD dwNotificationStatus; SERVICE_STATUS_PROCESS ServiceStatus;
                 DWORD dwNotificationTriggered; WCHAR *pszServiceNames; } notify2;
static int told;
static notify2 seen;
static WCHAR names[256];
static void CALLBACK notified(void *p)
{
    told++;
    seen = *(notify2 *)p;
    names[0] = 0;
    for (WCHAR *n = seen.pszServiceNames; n && *n; n += wcslen(n) + 1) { wcscat(names, n); wcscat(names, L";"); }
    if (seen.pszServiceNames) LocalFree(seen.pszServiceNames);   /* SERVICE_NOTIFY page: the callback frees it */
}
static BOOL wait_told(int n) { ULONGLONG end = GetTickCount64() + 10000; while (told < n && GetTickCount64() < end) SleepEx(1000, TRUE); return told >= n; }
static void part_wait(void)
{
    notify2 n = { 2, notified, NULL }, m = { 2, notified, NULL };
    SC_HANDLE h = make(L"TfsWait", L"run");
    if (!h) return;
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    DWORD pid = query(h).dwProcessId;
    CHECK(!NotifyServiceStatusChangeW(h, SERVICE_NOTIFY_STOPPED | SERVICE_NOTIFY_DELETE_PENDING, (void *)&n), "watch");
    CHECK(!NotifyServiceStatusChangeW(scm, SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED, (void *)&m), "watch the SCM");
    Sleep(200);
    ULONGLONG a = sleeps(GetCurrentProcessId()), sa = sleeps(pid);
    Sleep(1000);
    a = sleeps(GetCurrentProcessId()) - a; sa = sleeps(pid) - sa;
    printf("wake-ups in one second: %llu with a watched service, %llu in the idle service\n", a, sa);
    CHECK(a <= 3, "an idle watch wakes the program %llu times a second", a);
    CHECK(sa <= 1, "an idle service wakes %llu times a second", sa);
    CHECK(!told, "nothing happened yet");
    /* the service process is killed: no state file is written, its end is the news */
    HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    ULONGLONG t0 = GetTickCount64();
    CHECK(p && TerminateProcess(p, 3), "kill");
    CHECK(wait_told(1) && seen.dwNotificationTriggered == SERVICE_NOTIFY_STOPPED && seen.ServiceStatus.dwCurrentState == SERVICE_STOPPED &&
          seen.ServiceStatus.dwWin32ExitCode == ERROR_PROCESS_ABORTED, "told %d, %#lx", told, seen.dwNotificationTriggered);
    printf("a killed service was reported after %llu ms\n", GetTickCount64() - t0);
    /* services made and removed (SERVICE_NOTIFY page: a MULTI_SZ, "/" before the created ones) */
    SC_HANDLE o = make(L"TfsNews", L"run");
    CHECK(wait_told(2) && seen.dwNotificationTriggered == SERVICE_NOTIFY_CREATED && !wcscmp(names, L"/TfsNews;"), "told %d: %#lx %ls", told, seen.dwNotificationTriggered, names);
    CHECK(!NotifyServiceStatusChangeW(scm, SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED, (void *)&m), "watch the SCM again");
    CHECK(DeleteService(o) && CloseServiceHandle(o), "delete");
    CHECK(wait_told(3) && seen.dwNotificationTriggered == SERVICE_NOTIFY_DELETED && !wcscmp(names, L"TfsNews;"), "told %d: %#lx %ls", told, seen.dwNotificationTriggered, names);
    CHECK(!NotifyServiceStatusChangeW(h, SERVICE_NOTIFY_DELETE_PENDING, (void *)&n), "watch the deletion");
    CHECK(DeleteService(h), "delete");
    CHECK(wait_told(4) && seen.dwNotificationTriggered == SERVICE_NOTIFY_DELETE_PENDING, "told %d: %#lx", told, seen.dwNotificationTriggered);
}

/* ---- processes that do not run ---- */
static LONG (WINAPI *resume_process)(HANDLE);
static DWORD WINAPI resume_soon(void *p) { Sleep(600); return resume_process(p); }
static void part_held(const WCHAR *mode)
{
    limit(12000);
    if (!wcscmp(mode, L"db")) {   /* a stopped process holds services/scm.lock (CreateService may wait, not for good) */
        ULONGLONG t = GetTickCount64();
        SetEnvironmentVariableW(L"TITANIA_TEST_SCM_TIMEOUT", L"500");   /* (5 s) */
        FAILS(CreateServiceW(scm, L"TfsHeld", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL),
              ERROR_SERVICE_DATABASE_LOCKED);
        printf("refused after %llu ms\n", GetTickCount64() - t);
        return;
    }
    if (!wcscmp(mode, L"sched")) {   /* ... the Schedule service's start lock */
        SetEnvironmentVariableW(L"TITANIA_TEST_SCM_TIMEOUT", L"500");
        SC_HANDLE s = OpenServiceW(scm, L"Schedule", SERVICE_START);
        CHECK(s && !StartServiceW(s, 0, NULL), "Schedule");
        return;
    }
    if (!wcscmp(mode, L"control")) {   /* ... the lock file older versions kept beside the service's socket */
        SC_HANDLE h = make(L"TfsHeld", L"run");
        CHECK(h && StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
        stop(h);
        return;
    }
    /* a service process that does not answer: ERROR_SERVICE_REQUEST_TIMEOUT (ControlService page), each time in bounded
     * time, also with its queue of connections full (8 fit) */
    SC_HANDLE h = make(L"TfsStuck", L"run");
    CHECK(h && StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, query(h).dwProcessId);
    LONG (WINAPI *suspend)(HANDLE) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtSuspendProcess");
    CHECK(p && !suspend(p), "suspend");
    SetEnvironmentVariableW(L"TITANIA_TEST_SCM_TIMEOUT", L"50");
    for (int i = 0; i < 12; i++) { SERVICE_STATUS s; FAILS(ControlService(h, SERVICE_CONTROL_INTERROGATE, &s), ERROR_SERVICE_REQUEST_TIMEOUT); }
    /* one time limit for the whole request: the full queue moves on after 0.6 s, then the answer does not come
     * (bug: connect, send and answer had the time each, 1.6 s here) */
    resume_process = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtResumeProcess");
    CHECK(!resume_process(p), "resume");
    Sleep(300);
    CHECK(!suspend(p), "suspend");
    SetEnvironmentVariableW(L"TITANIA_TEST_SCM_TIMEOUT", L"50");
    for (int i = 0; i < 12; i++) { SERVICE_STATUS s; FAILS(ControlService(h, 200, &s), ERROR_SERVICE_REQUEST_TIMEOUT); }
    SetEnvironmentVariableW(L"TITANIA_TEST_SCM_TIMEOUT", L"1000");
    HANDLE t = CreateThread(NULL, 0, resume_soon, p, 0, NULL);
    ULONGLONG t0 = GetTickCount64();
    SERVICE_STATUS s;
    FAILS(ControlService(h, 200, &s), ERROR_SERVICE_REQUEST_TIMEOUT);
    t0 = GetTickCount64() - t0;
    printf("no answer: %llu ms\n", t0);
    CHECK(t0 >= 900 && t0 < 1400, "%llu ms, not 1000", t0);
    WaitForSingleObject(t, INFINITE);
    TerminateProcess(p, 0);
}

/* ---- quiet ---- */
/* ns of CPU time each thread of a process used so far (Linux' count), without tt-kuser, the clock every process has; the
 * result: what the threads that are there now used since *t was filled in (one that has ended meanwhile does not count).
 * whole: the same for the process, with the threads that have ended (Linux counts it in steps of 10 ms) */
typedef struct { ULONGLONG all, kuser, whole; int n; struct { DWORD tid; ULONGLONG ns; } t[256]; } cpu_times;
static ULONGLONG cpu(DWORD pid, cpu_times *t)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW fd; ULONGLONG sum = 0; char l[256]; cpu_times old = *t;
    t->n = 0;
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\*", linux_id(pid));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "/proc/%lu/task", pid);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.') continue;
        BOOL kuser = FALSE;
        for (int k = 0; k < 2; k++) {
            swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%ls\\%ls", linux_id(pid), fd.cFileName, k ? L"schedstat" : L"comm");
            FILE *s = _wfopen(p, L"r");
            BOOL got = s && fgets(l, sizeof l, s);
            if (s) fclose(s);
            if (!got) break;
            if (!k) { kuser = !strncmp(l, "tt-kuser", 8); continue; }
            ULONGLONG ns = _strtoui64(l, NULL, 10), was = 0;
            if (kuser) { t->kuser = ns; break; }
            DWORD tid = wcstoul(fd.cFileName, NULL, 10);
            for (int i = 0; i < old.n; i++) if (old.t[i].tid == tid && old.t[i].ns <= ns) was = old.t[i].ns;
            sum += ns - was;
            CHECK(t->n < 256, "threads");
            if (t->n < 256) { t->t[t->n].tid = tid; t->t[t->n++].ns = ns; }
        }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\stat", linux_id(pid));
    FILE *s = _wfopen(p, L"r");
    char all[1024] = "", *q;
    ULONGLONG user = 0, sys = 0;
    if (s) { fgets(all, sizeof all, s); fclose(s); }
    CHECK((q = strrchr(all, ')')) && sscanf(q + 1, " %*c %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %llu %llu", &user, &sys) == 2, "/proc/%lu/stat: %s", pid, all);
    t->all = (user + sys) * 10000000;
    ULONGLONG used = t->all - old.all, clock = t->kuser - old.kuser;
    t->whole = used > clock ? used - clock : 0;
    return sum;
}
static WINAPI DWORD burn(void *p)   /* 100 ms of CPU time */
{
    FILETIME c, e, k, u;
    (void)p;
    do GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u); while (k.dwLowDateTime + u.dwLowDateTime < 1000000);
    return 0;
}
static DWORD process(const WCHAR *exe, DWORD *parent)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e = { sizeof e };
    DWORD r = 0;
    for (BOOL ok = Process32FirstW(s, &e); ok && !r; ok = Process32NextW(s, &e)) if (!_wcsicmp(e.szExeFile, exe)) { r = e.th32ProcessID; if (parent) *parent = e.th32ParentProcessID; }
    CloseHandle(s);
    return r;
}
/* a busy loop uses the whole second; the session check and the reading here take a few ms */
static unsigned measured = ~0u;   /* bit n: the nth call measures */
static void quiet(const char *after)
{
    static DWORD sp; static int nth;
    if (!(measured >> nth++ & 1)) return;
    if (!sp) { sp = process(L"services.exe", NULL); CHECK(sp, "services.exe"); }
    Sleep(300);
    static cpu_times ta, tb;
    ULONGLONG a, b;
    cpu(GetCurrentProcessId(), &ta); cpu(sp, &tb);
    Sleep(1000);
    b = cpu(sp, &tb) / 1000; a = cpu(GetCurrentProcessId(), &ta) / 1000;
    ULONGLONG wa = ta.whole / 1000, wb = tb.whole / 1000;
    printf("CPU time in one second after %s: this program %llu us (whole %llu), services.exe %llu us (whole %llu)\n", after, a, wa, b, wb);
    CHECK(a < 50000, "after %s this program does not go quiet: %llu us", after, a);
    CHECK(b < 50000, "after %s services.exe does not go quiet: %llu us", after, b);
    CHECK(wa < 50000, "after %s this program does not go quiet, with ended threads: %llu us", after, wa);
    CHECK(wb < 50000, "after %s services.exe does not go quiet, with ended threads: %llu us", after, wb);
}
static void watch(SC_HANDLE h, DWORD mask)
{
    static notify2 n[16]; static int used;
    notify2 *p = &n[used++];
    p->dwVersion = 2; p->pfn = notified;
    DWORD e = NotifyServiceStatusChangeW(h, mask, (void *)p);
    CHECK(!e, "watch: %lu", e);
}
static void part_quiet(BOOL second)
{
    LONG (WINAPI *suspend)(HANDLE) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtSuspendProcess");
    LONG (WINAPI *resume)(HANDLE) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtResumeProcess");
    if (second) {   /* what the last session left: stopped, crashed, stopped by the session's end */
        for (int i = 0; i < 3; i++) {
            SC_HANDLE h = OpenServiceW(scm, (const WCHAR *[]){ L"TfsQ1", L"TfsQ2", L"TfsQ4" }[i], SERVICE_ALL_ACCESS);
            CHECK(h && query(h).dwCurrentState == SERVICE_STOPPED, "service %d", i);
            watch(h, SERVICE_NOTIFY_RUNNING);
        }
        fence();   /* services.exe has started up */
        quiet("a session change");
        static cpu_times t;   /* a thread that started and ended between two looks counts */
        cpu(GetCurrentProcessId(), &t);
        HANDLE b = CreateThread(NULL, 0, burn, NULL, 0, NULL);
        CHECK(b && !WaitForSingleObject(b, 10000), "burn");
        cpu(GetCurrentProcessId(), &t);
        CHECK(t.whole >= 50000000, "an ended thread's 100 ms do not count: %llu ns", t.whole);
        return;
    }
    fence();   /* services.exe has started up */
    SC_HANDLE h = make(L"TfsQ1", L"run"), c = make(L"TfsQ2", L"run"), d = make(L"TfsQ3", L"run"), w = make(L"TfsQ4", L"run");
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    watch(h, SERVICE_NOTIFY_STOPPED);
    quiet("a start");
    stop(h);
    CHECK(wait_told(1), "told");
    watch(h, SERVICE_NOTIFY_RUNNING);
    quiet("a stop, the stopped service watched");
    CHECK(StartServiceW(c, 0, NULL) && reach(c, SERVICE_RUNNING), "start");
    watch(c, SERVICE_NOTIFY_PAUSED);
    HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, query(c).dwProcessId);
    CHECK(p && TerminateProcess(p, 3) && reach(c, SERVICE_STOPPED), "kill");
    quiet("a crash, the service watched");
    if (measured == 7) return;
    /* the state file is gone before services.exe looks: it stands still from the stop to the delete */
    CHECK(StartServiceW(d, 0, NULL) && reach(d, SERVICE_RUNNING), "start");
    fence();   /* (services.exe has seen it running) */
    p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, process(L"services.exe", NULL));
    HANDLE dp = OpenProcess(SYNCHRONIZE, FALSE, query(d).dwProcessId);
    CHECK(p && !suspend(p), "suspend services.exe");
    stop(d);
    CHECK(dp && !WaitForSingleObject(dp, 10000), "its process ends");
    CHECK(DeleteService(d) && CloseServiceHandle(d), "delete");
    CHECK(!resume(p), "resume");
    quiet("a stop and delete");
    CHECK(StartServiceW(w, 0, NULL) && reach(w, SERVICE_RUNNING), "start");
    SC_HANDLE w2 = OpenServiceW(scm, L"TfsQ4", SERVICE_QUERY_STATUS);
    watch(w2, SERVICE_NOTIFY_STOPPED);
    CHECK(CloseServiceHandle(w2), "close");
    quiet("a watched handle was closed");
    CHECK(told == 1, "told %d times, not once", told);
}

/* ---- failures and the session ---- */
static void part_old(BOOL second)
{
    if (second) {   /* (bug: the last session's stop with an error, seen first now, started it again) */
        fence();
        CHECK(log_lines(L"TfsOldErr", NULL, 0, NULL) == 1, "%d starts, not 1", log_lines(L"TfsOldErr", NULL, 0, NULL));
        CHECK(log_lines(L"TfsOldAhead", NULL, 0, NULL) == 1, "its time still to come: %d starts, not 1", log_lines(L"TfsOldAhead", NULL, 0, NULL));
        return;
    }
    SC_HANDLE h = make(L"TfsOldErr", L"error"), ahead = make(L"TfsOldAhead", L"error");
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_STOPPED), "stops with an error");
    CHECK(StartServiceW(ahead, 0, NULL) && reach(ahead, SERVICE_STOPPED), "stops with an error");
    fence();   /* services.exe has seen that: no actions were set */
    SERVICE_FAILURE_ACTIONS_FLAG fl = { TRUE };
    SC_ACTION a = { SC_ACTION_RESTART, 0 };
    set_actions(h, INFINITE, NULL, 1, &a);
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &fl), "flag");
    set_actions(ahead, INFINITE, NULL, 1, &a);
    CHECK(ChangeServiceConfig2W(ahead, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &fl), "flag");
}
/* services.exe has looked at every state up to now and waits for the next: none of its threads is in a look (500 ms) for 300 ms */
static void looked(void)
{
    WCHAR p[MAX_PATH]; char l[128]; WIN32_FIND_DATAW fd; DWORD pid = process(L"services.exe", NULL); int still = 0, seen = 0;
    for (int i = 0; i < 1000 && still < 30; i++, still++, Sleep(10)) {
        swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\*", linux_id(pid));
        HANDLE f = FindFirstFileW(p, &fd);
        CHECK(f != INVALID_HANDLE_VALUE, "services.exe");
        do {
            swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%ls\\wchan", linux_id(pid), fd.cFileName);
            FILE *w = fd.cFileName[0] == '.' ? NULL : _wfopen(p, L"r");
            if (w) { if (fgets(l, sizeof l, w)) { if (strstr(l, "nanosleep")) still = -1; if (strcmp(l, "0")) seen = 1; } fclose(w); }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    CHECK(still == 30, "services.exe looks on and on");
    CHECK(seen, "the kernel does not show what the threads of services.exe wait for");
}
/* who asks for the state reads TfsLook's file, waits 500 ms (TITANIA_TEST_SCM_LOOK), then asks whether its process lives:
 * by then it has reported SERVICE_STOPPED and ended (bug: a crash, started again and shown with 1067). The script gives that wait
 * to services.exe, and to the program that shows the state (step 2) */
static void part_look(const WCHAR *step)
{
    SC_HANDLE h; SC_ACTION a = { SC_ACTION_RESTART, 0 };
    if (!wcscmp(step, L"2")) {
        BOOL ran = FALSE, ended = FALSE;
        CHECK((h = OpenServiceW(scm, L"TfsLook", SERVICE_QUERY_STATUS)) != NULL, "open");
        log_line(L"looking", "looking");   /* (the service stops now) */
        for (int i = 0; i < 20 && !ended; i++) {
            SERVICE_STATUS_PROCESS q = query(h);
            CHECK(!q.dwWin32ExitCode, "state %lu, exit code %lu", q.dwCurrentState, q.dwWin32ExitCode);
            ran = ran || q.dwCurrentState == SERVICE_RUNNING; ended = q.dwCurrentState == SERVICE_STOPPED;
        }
        CHECK(ended, "not stopped");
        printf("it was seen running: %d\n", ran);
        return;
    }
    if (!wcscmp(step, L"-count")) { fence(); CHECK(log_lines(L"TfsLook", NULL, 0, NULL) == 2, "%d starts, not 2", log_lines(L"TfsLook", NULL, 0, NULL)); return; }
    h = make(L"TfsLook", L"look");
    set_actions(h, INFINITE, NULL, 1, &a);
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    if (!*step) looked();
    stop(h);
    if (*step) { CHECK(StartServiceW(h, 0, NULL), "start"); return; }
    fence();
    CHECK(log_lines(L"TfsLook", NULL, 0, NULL) == 1, "%d starts after a clean stop, not 1", log_lines(L"TfsLook", NULL, 0, NULL));
}
/* what a failed check of part_early says of its service: state, exit code, whether its process p lives, its log */
static const char *early_is(SC_HANDLE h, HANDLE p)
{
    static char t[4096]; char l[2048]; WCHAR f[MAX_PATH]; SERVICE_STATUS_PROCESS q = query(h);
    swprintf(f, MAX_PATH, L"%ls\\TfsEarly.log", dir);
    FILE *in = _wfopen(f, L"r");
    l[in ? fread(l, 1, sizeof l - 1, in) : 0] = 0;
    if (in) fclose(in);
    snprintf(t, sizeof t, "state %lu, exit code %lu, process %lu %s, its log:\n%s", q.dwCurrentState, q.dwWin32ExitCode, q.dwProcessId,
             !p ? "not opened" : WaitForSingleObject(p, 0) ? "lives" : "has ended", l);
    return t;
}
/* the script stops services.exe and explorer.exe as soon as they exist, before their first steps, and lets them go on
 * when "go" is logged */
static void part_early(void)
{
    CHECK(starts(L"caught", 2), "services.exe and explorer.exe are stopped");
    SC_HANDLE h = make(L"TfsEarly", L"crash2");
    SC_ACTION a = { SC_ACTION_RESTART, 0 };
    set_actions(h, INFINITE, NULL, 1, &a);
    HANDLE p = NULL;
    const BOOL ran = StartServiceW(h, 0, NULL);
    CHECK(ran, "%s", early_is(h, p));
    if (ran) p = OpenProcess(SYNCHRONIZE, FALSE, query(h).dwProcessId);   /* (NULL: it has crashed already) */
    CHECK(reach(h, SERVICE_STOPPED), "%s", early_is(h, p));
    log_line(L"go", "go");
    CHECK(starts(L"TfsEarly", 2), "a crash before services.exe looked first is a failure too");
    /* explorer.exe lists itself after this program did: it is nobody's child then too (bug: this program's) */
    DWORD parent = 0, me = GetCurrentProcessId();
    for (int i = 0; i < 40 && !parent; i++) { CHECK(process(L"explorer.exe", &parent), "explorer.exe"); Sleep(50); }
    CHECK(!parent, "explorer.exe's parent is %lu (this program: %lu), not 0", parent, me);
}
/* the session ends while a service crashes at every start and what failure commands and services started still runs: a
 * command, which ends with the session, and what runs on: the program of a cmd /c, a running service's and a stopped one's
 * program */
static void part_last(void)
{
    WCHAR cmd[3 * MAX_PATH];
    SC_HANDLE h = make(L"TfsLast", L"crash"), c = make(L"TfsLastCmd", L"crash");
    SC_ACTION r = { SC_ACTION_RESTART, 0 }, x = { SC_ACTION_RUN_COMMAND, 0 };
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" failsleep %ls sleep-command", self, dir);
    set_actions(h, INFINITE, NULL, 1, &r);
    set_actions(c, INFINITE, cmd, 1, &x);
    SC_HANDLE c2 = make(L"TfsLastCmd2", L"crash"), s1 = make(L"TfsLastHelper", L"helper"), s2 = make(L"TfsLastHelper2", L"helperstop");
    swprintf(cmd, 3 * MAX_PATH, L"C:\\windows\\system32\\cmd.exe /c \"\"%ls\" failsleep %ls sleep-program\"", self, dir);
    set_actions(c2, INFINITE, cmd, 1, &x);
    CHECK(StartServiceW(c2, 0, NULL) && StartServiceW(s1, 0, NULL) && StartServiceW(s2, 0, NULL), "start");
    CHECK(StartServiceW(c, 0, NULL) && StartServiceW(h, 0, NULL), "start");
    for (int i = 0; i < 4; i++) {
        const WCHAR *n = (const WCHAR *[]){ L"sleep-command", L"sleep-program", L"sleep-helper", L"sleep-helperstop" }[i];
        CHECK(starts(n, 1), "%ls runs", n);
    }
    CHECK(starts(L"TfsLast", 4), "restarts while the session lasts");
}

/* ---- lists ---- */
/* the names EnumServicesStatusEx(W) gives with a buffer for a few services at a time; between() after every call */
enum { PLAIN, EX, GROUP };   /* EnumServicesStatusW, ...ExW, EnumServiceGroupW */
static BOOL (WINAPI *group_w)(SC_HANDLE, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, const WCHAR *);
static DWORD high;   /* a resume handle that is more than a position */
static int in_pieces(WCHAR (*names)[256], int max, int ex, void (*between)(const WCHAR *))
{
    static BYTE b[800]; DWORD need, count, resume = 0; int n = 0; BOOL ok;
    do {
        ok = ex == GROUP ? group_w(scm, SERVICE_WIN32, SERVICE_STATE_ALL, b, sizeof b, &need, &count, &resume, L"TfsGroup")
           : ex ? EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, b, sizeof b, &need, &count, &resume, NULL)
                : EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)b, sizeof b, &need, &count, &resume);
        CHECK(ok || GetLastError() == ERROR_MORE_DATA, "a piece");
        CHECK(count, "an empty piece");
        for (DWORD i = 0; i < count && n < max; i++) wcscpy(names[n++], ex == EX ? ((ENUM_SERVICE_STATUS_PROCESSW *)b)[i].lpServiceName : ((ENUM_SERVICE_STATUSW *)b)[i].lpServiceName);
        if (!ok && resume > 0xFFFF) high = resume;
        if (!ok && between) between(names[n - 1]);
    } while (!ok && count && n < max);
    CHECK(!resume, "the handle at the end: %lu", resume);
    return n;
}
static int piece;
static int ngone;
static void grouped(const WCHAR *name)
{
    SC_HANDLE h = make(name, L"run");
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, L"TfsGroup", NULL, NULL, NULL, NULL, NULL), "group");
    CloseServiceHandle(h);
}
static void delete(const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    CHECK(h && DeleteService(h), "delete %ls", name);
    CloseServiceHandle(h);
}
/* the last service the list gave is deleted, and a new one created that comes before it */
static void come_and_go(const WCHAR *last)
{
    WCHAR n[64];
    if (_wcsnicmp(last, L"TfsList", 7)) return;
    delete(last);
    ngone++;
    swprintf(n, 64, L"TfsLiss%d", ++piece);   /* before every TfsList */
    grouped(n);
    if (piece % 2) delete(n);   /* once the numbers stay, once not */
}
/* the thread waits at TfsLook (not: h, it or its process, ended before) */
static BOOL looks(HANDLE h, DWORD pid, DWORD tid)
{
    WCHAR p[MAX_PATH]; char l[128]; BOOL waits = FALSE;
    swprintf(p, MAX_PATH, L"Z:\\proc\\%lu\\task\\%lu\\wchan", linux_id(pid), linux_id(tid));
    while (!waits && WaitForSingleObject(h, 2)) {
        FILE *f = _wfopen(p, L"r");
        if (f) { if (fgets(l, sizeof l, f)) waits = strstr(l, "nanosleep") != NULL; fclose(f); }
    }
    return waits;
}
/* WMI's list of services starts with 32 KB and has 4 KB to spare the second time: 60 services with long display names, and 30
 * that get one in between (bug: no services at all). All are read before TfsLook */
static DWORD WINAPI wmi_look(void *found)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL; IEnumWbemClassObject *en = NULL; IWbemClassObject *o = NULL; ULONG n = 0;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(!CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) &&
          !IWbemLocator_ConnectServer(loc, SysAllocString(L"root\\cimv2"), NULL, NULL, NULL, 0, NULL, NULL, &svc) &&
          !IWbemServices_ExecQuery(svc, SysAllocString(L"WQL"), SysAllocString(L"SELECT Name FROM Win32_Service WHERE Name='TfsLook'"),
                                   WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en), "WMI");
    if (en) IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &n);
    *(ULONG *)found = n;
    return 0;
}
static void wmi_grown(void)
{
    WCHAR name[64], longer[251]; SC_HANDLE h[90]; ULONG found = 0; DWORD tid;
    for (int i = 0; i < 250; i++) longer[i] = 'x';
    longer[250] = 0;
    for (int i = 0; i < 90; i++) {
        swprintf(name, 64, L"TfsBig%02d", i);
        h[i] = make(name, L"run");
        if (i < 60) CHECK(ChangeServiceConfigW(h[i], SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, longer), "long");
    }
    HANDLE t = CreateThread(NULL, 0, wmi_look, &found, 0, &tid);
    CHECK(looks(t, GetCurrentProcessId(), tid), "WMI does not look at TfsLook");
    for (int i = 60; i < 90; i++) CHECK(ChangeServiceConfigW(h[i], SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, longer), "long");
    WaitForSingleObject(t, INFINITE);
    CHECK(found == 1, "WMI gives %lu services", found);
    for (int i = 0; i < 90; i++) { DeleteService(h[i]); CloseServiceHandle(h[i]); }
}
/* many lists read at once: only the latest 256 resume handles are remembered; an old one is a position */
static void old_handle(WCHAR (*all)[256])
{
    static BYTE b[800], big[65536]; WCHAR name[64]; DWORD need, count, r, pos = 0, given = 0;
    for (int k = 0; given < 300; k++) {   /* every service moves one place on: other handles, at positions before the old one's */
        swprintf(name, 64, L"AAATfs%03d", 999 - k);
        CloseServiceHandle(make(name, L"run"));
        if (k < 2) { in_pieces(all, 256, PLAIN, NULL); pos = high & 0xFFFF; continue; }
        CHECK(pos > 20, "no late handle above 65535: %lx", high);
        if (pos <= 20) return;
        for (DWORD i = 0, end = 0; i < pos - 12; i++) {
            r = 0x7FFF0000 | i;
            CHECK(!EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)b, sizeof b, &need, &count, &r) && count && (r & 0xFFFF) == i + count && i + count < pos, "piece at %lu: %lx", i, r);
            given += i + count != end;   /* (two pieces may end at the same service: one handle) */
            end = i + count;
        }
    }
    r = 0;
    CHECK(EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)big, sizeof big, &need, &count, &r) && count > pos, "the whole list");
    r = high;
    EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)b, sizeof b, &need, &count, &r);
    const WCHAR *got = count ? ((ENUM_SERVICE_STATUSW *)b)[0].lpServiceName : L"", *want = ((ENUM_SERVICE_STATUSW *)big)[pos].lpServiceName;
    CHECK(!wcscmp(got, want), "handle %lx: %ls, not %ls", high, got, want);
}
/* the program's output while this program lengthens the display name of a running service between its size call and its
 * data call (TITANIA_TEST_SCM_LOOK=TfsLook: a list waits 500 ms at that service, after it read its name) */
static void grown(const WCHAR *cmdline, const WCHAR *find)
{
    static char got[65536]; WCHAR cl[512], longer[251];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r, w; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD n, len = 0;
    SC_HANDLE h = OpenServiceW(scm, L"TfsLook", SERVICE_CHANGE_CONFIG);
    CHECK(h && ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"TfsLook"), "short");
    CreatePipe(&r, &w, &sa, 1 << 20);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = w;
    wcscpy(cl, cmdline);
    CHECK(CreateProcessW(NULL, cl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%ls", cmdline);
    CloseHandle(w);
    CHECK(looks(pi.hProcess, pi.dwProcessId, pi.dwThreadId), "%ls does not look at TfsLook", cmdline);
    for (int i = 0; i < 250; i++) longer[i] = 'x';
    longer[250] = 0;
    memcpy(longer, L"TfsLook", 7 * sizeof(WCHAR));
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, longer), "long");
    while (len < sizeof got - 1 && ReadFile(r, got + len, sizeof got - 1 - len, &n, NULL) && n) len += n;
    got[len] = 0;
    WaitForSingleObject(pi.hProcess, INFINITE);
    WCHAR *wide = calloc(len + 1, 2);
    MultiByteToWideChar(CP_ACP, 0, got, -1, wide, len + 1);
    CHECK(wcsstr(wide, find), "%ls: no %ls in %lu bytes: %.300s", cmdline, find, len, got);
    free(wide); CloseHandle(r); CloseServiceHandle(h);
}
/* second: the programs that list services (net, sc, tasklist) */
static void part_list(BOOL second)
{
    static WCHAR all[256][256], n[256][256], name[64];
    if (second) {
        grown(L"net.exe start", L"TfsLook");
        grown(L"sc.exe query", L"SERVICE_NAME: TfsLook");
        grown(L"tasklist.exe /svc", L"TfsLook");
        return;
    }
    for (int i = 0; i < 24; i++) { swprintf(name, 64, L"TfsList%02d", i); grouped(name); }
    group_w = (void *)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "EnumServiceGroupW");
    for (int ex = PLAIN; ex <= GROUP; ex++) {
        int na = in_pieces(all, 256, ex, NULL);
        ngone = 0;
        int nn = in_pieces(n, 256, ex, come_and_go);
        CHECK(ngone >= 2, "%d deleted in between", ngone);
        for (int i = 0; i < na; i++) {
            int seen = 0;
            for (int k = 0; k < nn; k++) seen += !wcscmp(all[i], n[k]);
            CHECK(seen == 1, "Ex %d: %ls is listed %d times", ex, all[i], seen);
        }
        for (int i = 1; i < nn; i++) CHECK(_wcsicmp(n[i - 1], n[i]) < 0, "Ex %d: %ls after %ls", ex, n[i], n[i - 1]);
    }
    old_handle(all);
}

/* ---- sessions ---- */
static HANDLE sess_mutex, sess_mutex_g;
/* what the program "where" wrote down; it wrote it once */
static void was(const WCHAR *log, const char *want)
{
    char l[8192] = "";
    BOOL ran = starts(log, 1);
    for (int i = 0; i < 500 && (log_lines(log, NULL, 0, l), !strchr(l, '\n')); i++) Sleep(10);   /* (the line's end) */
    l[strcspn(l, "\r\n")] = 0;
    printf("%ls: %s\n", log, l);
    CHECK(ran && strstr(l, want), "%ls: %s, not %s", log, l, want);
}
#define IN_USER "session=1 wts=1 token=1 visible=1 local=1 global=1 window=1"
#define IN_ZERO "session=0 wts=0 token=0 visible=0 local=0 global=1 window="
static DWORD run(const WCHAR *fmt, ...)
{
    WCHAR cl[4 * MAX_PATH]; va_list a; DWORD code = 99; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    va_start(a, fmt); _vsnwprintf(cl, 4 * MAX_PATH, fmt, a); va_end(a);
    CHECK(CreateProcessW(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%ls", cl);
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static void part_parent(void)
{
    HANDLE own, user = NULL, low = NULL, p;
    SC_HANDLE h = make(L"TfsParent", L"parent");
    CHECK(h && StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    CHECK(starts(L"svc-done", 1), "the service's programs");
    was(L"svc-done", "1 0");
    was(L"svc-explorer", IN_ZERO);   /* (Win11 26100, question 133: a service's child stays in session 0 whatever parent it names) */
    was(L"svc-plain", IN_ZERO);
    was(L"svc-user", IN_USER);       /* (bug: its token said session 0) */
    was(L"svc-both", IN_ZERO);
    /* a parent in session 0: this program's session, the parent's token (Win11 26100, q1440.session0.parent.svchost.exe) */
    SERVICE_STATUS_PROCESS sp; DWORD got;
    CHECK(QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &got) && (p = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, sp.dwProcessId)) &&
          start_where(L"by-service", p, NULL), "by-service");
    was(L"by-service", IN_USER " elevated=1"); was(L"by-service", " job=0");
    stop(h);
    /* the token of the parent: not elevated; one privilege; Low integrity */
    static const char *const want[] = { "elevated=0 il=8192", " privs=1", "elevated=1 il=4096" };   /* (bug: this program's, elevated and High) */
    BYTE sid[] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 16, 0, 0 };
    TOKEN_MANDATORY_LABEL lab = { { sid, SE_GROUP_INTEGRITY } };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) && CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &user), "a token with one privilege");
    CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &low) && SetTokenInformation(low, TokenIntegrityLevel, &lab, sizeof lab), "a Low token");
    CHECK(!run(L"schtasks.exe /create /f /tn TfsParent /sc once /st 23:59 /tr \"\\\"%ls\\\" failsleep %ls parent0\"", self, dir) && !run(L"schtasks.exe /run /tn TfsParent"), "the user's own token: a task's");
    for (int i = 0; i < 3; i++) {
        WCHAR cmd[3 * MAX_PATH], log[32]; char pid[32] = ""; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" failsleep %ls parent%d", self, dir, i);
        CHECK(!i || CreateProcessAsUserW(i == 1 ? user : low, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "a parent");
        swprintf(log, 32, L"parent%d", i);
        CHECK(starts(log, 1), "%ls", log);
        for (int k = 0; k < 500 && (log_lines(log, NULL, 0, pid), !strchr(pid, '\n')); k++) Sleep(10);   /* (the line's end) */
        p = OpenProcess(PROCESS_CREATE_PROCESS | PROCESS_TERMINATE, FALSE, windows_id(atoi(pid)));
        swprintf(log, 32, L"by-parent%d", i);
        CHECK(p && start_where(log, p, NULL), "%ls", log);
        was(log, want[i]);
        TerminateProcess(p, 0);
    }
    /* a job of this program: its child is in it, one with explorer.exe as the parent is not (Win11 26100, question 133) */
    HANDLE job = CreateJobObjectW(NULL, NULL), ex = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, process(L"explorer.exe", NULL));
    CHECK(AssignProcessToJobObject(job, GetCurrentProcess()), "in a job");
    CHECK(start_where(L"in-job", NULL, NULL) && ex && start_where(L"in-explorers", ex, NULL), "children");
    was(L"in-job", " job=1");
    was(L"in-explorers", " job=0");   /* (bug: in this program's job) */
    CHECK(relative(L"outsider", L"held", L"job", 0, limited()), "a member of a job of ours");
    was(L"held-job-done", "own=1816 other=0 away=0");   /* (bug: 1816 and 5 for all) */
    was(L"held-job0", " job=0"); was(L"held-job1", " job=0");
    CHECK(start_where(L"by-self", GetCurrentProcess(), NULL), "by-self");
    was(L"by-self", "elevated=1 il=12288");
    CHECK(AssignProcessToJobObject(limited(), GetCurrentProcess()), "in a job with a limit");
    outsider(L"own-job");
    was(L"own-job-done", "own=1816 other=0 away=0");   /* (bug: 5 for the last) */
    was(L"own-job0", " job=0"); was(L"own-job1", " job=0");
}
static void stored(const WCHAR *name, const char *logon, const char *level)   /* what schtasks /query /xml shows; "": nothing */
{
    WCHAR path[MAX_PATH]; static char b[32768]; const char *const want[] = { logon, level }; int n = 0, c;
    swprintf(path, MAX_PATH, L"%ls\\stored.xml", dir);
    CHECK(!run(L"C:\\windows\\system32\\cmd.exe /c schtasks.exe /query /tn Tfs-%ls /xml > \"%ls\"", name, path), "query %ls", name);
    FILE *f = _wfopen(path, L"rb");
    while (f && (c = fgetc(f)) != EOF && n < (int)sizeof b - 1) if (c) b[n++] = c;
    b[n] = 0;
    if (f) fclose(f);
    CHECK(strstr(b, "<Exec>"), "%ls: %s", name, b);
    for (int i = 0; i < 2; i++) {
        const char *tag = i ? "<RunLevel>" : "<LogonType>", *at = strstr(b, tag);
        int len = at ? (int)strcspn(at += strlen(tag), "<") : 0;
        CHECK(len == (int)strlen(want[i]) && !strncmp(at ? at : "", want[i], len), "%ls: %s%.*s, not %s", name, tag, len, at ? at : "", want[i]);
    }
}
/* Windows 11 26100, question 133: a task with InteractiveToken runs in the user's session, with S4U and as SYSTEM in session 0;
 * each in a job, and its children only in the user's session. TASK_LOGON_TYPE page: INTERACTIVE_TOKEN_OR_PASSWORD is "identical to
 * TASK_LOGON_PASSWORD". Question 150, rows q1440.taskjob.* and q1440.schtasks.create.*: without LogonType and for a group the user's
 * session too; the class, the parent, the error for a child that asks to break away, and what schtasks stores */
static void part_tasks(void)
{
    static const struct { const WCHAR *name, *opt, *principal; const char *want, *logon, *level; } t[] = {
        { L"plain", L"", NULL, IN_USER " elevated=0", "InteractiveToken", "" }, { L"highest", L"/rl HIGHEST", NULL, IN_USER " elevated=1", "InteractiveToken", "HighestAvailable" },
        { L"it", L"/ru me /rp x /it", NULL, IN_USER },
        { L"system", L"/ru SYSTEM", NULL, IN_ZERO, "", "" }, { L"network", L"/ru \"NT AUTHORITY\\NETWORK SERVICE\"", NULL, IN_ZERO, "", "" }, { L"np", L"/np", NULL, IN_ZERO }, { L"rp", L"/ru me /rp x", NULL, IN_ZERO, "Password", "" },
        { L"x-token", NULL, L"<LogonType>InteractiveToken</LogonType>", IN_USER },
        { L"x-token-system", NULL, L"<UserId>S-1-5-18</UserId><LogonType>InteractiveToken</LogonType>", IN_ZERO },
        { L"x-local", NULL, L"<UserId>S-1-5-19</UserId>", IN_ZERO }, { L"x-s4u", NULL, L"<LogonType>S4U</LogonType>", IN_ZERO },
        { L"x-password", NULL, L"<LogonType>Password</LogonType>", IN_ZERO }, { L"x-either", NULL, L"<LogonType>InteractiveTokenOrPassword</LogonType>", IN_ZERO },
        { L"x-none", NULL, L"", IN_USER }, { L"x-group", NULL, L"<GroupId>S-1-5-32-545</GroupId>", IN_USER },   /* (bug: session 0) */
        { L"x-admins", NULL, L"<GroupId>S-1-5-32-544</GroupId>", IN_USER }, { L"x-user", NULL, L"<UserId>%ls</UserId>", IN_USER },
        { L"x-no-principals", NULL, NULL, IN_USER },
    };
    WCHAR me[256], opt[512], path[MAX_PATH]; DWORD n = 256;
    GetUserNameW(me, &n);
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        if (t[i].opt) {
            wcscpy(opt, t[i].opt);
            if (!wcsncmp(opt, L"/ru me", 6)) swprintf(opt, 512, L"/ru \"%ls\"%ls", me, t[i].opt + 6);
            CHECK(!run(L"schtasks.exe /create /f /tn Tfs-%ls /sc once /st 23:59 %ls /tr \"\\\"%ls\\\" family %ls task-%ls\"", t[i].name, opt, self, dir, t[i].name), "create %ls", t[i].name);
        } else {
            swprintf(path, MAX_PATH, L"%ls\\task.xml", dir);
            FILE *f = _wfopen(path, L"w");
            fprintf(f, "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers/>");
            if (t[i].principal) {
                swprintf(opt, 512, t[i].principal, me);
                fprintf(f, "<Principals><Principal id=\"Author\">%ls</Principal></Principals>", opt);
            }
            fprintf(f, "<Settings/><Actions%s><Exec><Command>%ls</Command><Arguments>family %ls task-%ls</Arguments></Exec></Actions></Task>", t[i].principal ? " Context=\"Author\"" : "", self, dir, t[i].name);
            fclose(f);
            CHECK(!run(L"schtasks.exe /create /f /tn Tfs-%ls /xml \"%ls\"", t[i].name, path), "create %ls", t[i].name);
        }
        if (t[i].logon) stored(t[i].name, t[i].logon, t[i].level);
        CHECK(!run(L"schtasks.exe /run /tn Tfs-%ls", t[i].name), "run %ls", t[i].name);
    }
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        static const WCHAR *const who[] = { L"", L"-child", L"-child-grandchild", L"-away", L"-own" };
        WCHAR l[64]; BOOL user = !strncmp(t[i].want, "session=1", 9);
        swprintf(l, 64, L"task-%ls-done", t[i].name);
        was(l, user ? "kid=1 away=0 error=5 own=1 parent=svchost.exe" : "kid=1 away=1 error=0 own=1 parent=svchost.exe");   /* (bug: 1 for all) */
        for (int k = 0; k < 5; k++) {
            if (user && k == 3) continue;   /* refused */
            swprintf(l, 64, L"task-%ls%ls", t[i].name, who[k]);
            was(l, t[i].want);
            was(l, k == 0 || k == 4 || (user && k < 3) ? " job=1" : " job=0");   /* (bug: in no job) */
            if (!k) was(l, " class=4000");   /* (bug: 20) */
        }
    }
}
/* "start the game elevated without a prompt": a service runs, this program starts a task and ends; the task's program starts
 * another one and ends. The script looks at what is left */
static void part_stays(void)
{
    SC_HANDLE h = make(L"TfsStays", L"run");
    CHECK(h && StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    CHECK(!run(L"schtasks.exe /create /f /tn TfsGame /sc once /st 23:59 /rl HIGHEST /tr \"\\\"%ls\\\" launch %ls\"", self, dir), "create");
    CHECK(!run(L"schtasks.exe /run /tn TfsGame"), "run");
    CHECK(starts(L"sleep-launch", 1), "the game");
}

/* ---- a change that cannot be completed ---- */
/* the script made TfsUndo's file a mount point and TfsUndoNew's a directory: storing fails at its last step, the rename */
static void part_undo(int step)
{
    WCHAR txt[256], path[MAX_PATH], pfx[MAX_PATH];
    if (step == 1) { make(L"TfsUndo", L"run"); return; }
    SC_HANDLE h = OpenServiceW(scm, L"TfsUndo", SERVICE_ALL_ACCESS), n;
    CHECK(h != NULL, "TfsUndo");
    BOOL ok = ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"New name");
    SetLastError(0);
    if (step == 2) {
        CHECK(!ok && !wcscmp(display(h), L"TfsUndo"), "changed %d, %ls", ok, display(h));
        CHECK(reg_text(L"TfsUndo", L"DisplayName", txt, sizeof txt) && !wcscmp(txt, L"TfsUndo"), "the registry keeps %ls", txt);
        n = CreateServiceW(scm, L"TfsUndoNew", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
        CHECK(!n && GetLastError(), "created");
        CHECK(!reg_text(L"TfsUndoNew", L"ImagePath", txt, sizeof txt), "a key of the failed service is left");
        GetEnvironmentVariableW(L"TITANIA_PREFIX", pfx, MAX_PATH);
        for (int i = 0; i < 3; i++) {
            swprintf(path, MAX_PATH, L"Z:%ls\\services\\%ls", pfx, (const WCHAR *[]){ L"tfsundonew.state", L"tfsundonew.conf.new", L"tfsundo.conf.new" }[i]);
            CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "left behind: %ls", path);
        }
    } else {
        CHECK(ok && !wcscmp(display(h), L"New name") && reg_text(L"TfsUndo", L"DisplayName", txt, sizeof txt) && !wcscmp(txt, L"New name"), "changed now");
        CHECK(make(L"TfsUndoNew", L"run"), "created now");
    }
}

/* ---- the command line: ImagePath ---- */
/* q1440.path.* of Windows 11 26100 (run 24, sweep377, the same on x64 and x86): the registry keeps the text (REG_EXPAND_SZ),
 * QueryServiceConfig gives the expanded one, and services.exe expands it with its own environment, the system's, of a 64-bit
 * program. shown: what QueryServiceConfig gives, NULL: "path as given"; err: StartService's */
static const struct { const WCHAR *exe, *shown; DWORD err; BOOL alone; } paths[] = {
    { L"\"%SystemRoot%\\temp\\tfsexp.exe\"", L"\"C:\\windows\\temp\\tfsexp.exe\"", 0, 0 },
    { L"%SystemRoot%\\temp\\tfsexp.exe", L"C:\\windows\\temp\\tfsexp.exe", 0, 0 },
    { L"\"%ProgramFiles%\\Tfs Exp\\tfsexp.exe\"", L"\"C:\\Program Files\\Tfs Exp\\tfsexp.exe\"", 0, 0 },   /* (of a 32-bit caller too) */
    { L"%ProgramData%\\Tfs\\tfsexp.exe", L"C:\\ProgramData\\Tfs\\tfsexp.exe", 0, 0 },
    { L"%tfsdir%\\tfsexp.exe", L"C:\\ProgramData\\Tfs\\tfsexp.exe", 0, 0 },
    { L"%TfsBin%\\tfsexp.exe", L"C:\\ProgramData\\Tfs\\tfsexp.exe", 0, 0 },   /* a value that names a plain one of the same key */
    { L"%TfsRaw%\\tfsexp.exe", L"%ProgramData%\\Tfs\\tfsexp.exe", ERROR_FILE_NOT_FOUND, 0 },   /* REG_SZ: the value is the text as it is */
    /* the caller's environment does not choose the program */
    { L"%systemroot%\\temp\\tfsexp.exe", L"C:\\windows\\temp\\tfsexp.exe", 0, 0 },
    { L"%TfsMine%\\tfsexp.exe", NULL, ERROR_FILE_NOT_FOUND, 0 },
    { L"%TEMP%\\tfsnone.exe", L"C:\\windows\\TEMP\\tfsnone.exe", ERROR_FILE_NOT_FOUND, 0 },
    { L"\"C:\\windows\\temp\\tfsexp\"", NULL, 0, 0 },
    { L"\"C:\\Program Files\\Tfs Exp\\tfsexp.exe\"", NULL, 0, 0 },
    { L"\\??\\C:\\windows\\temp\\tfsexp.exe", NULL, ERROR_INVALID_NAME, 0 },
    { L"\\SystemRoot\\temp\\tfsexp.exe", NULL, 0, 0 },
    { L"system32\\..\\temp\\tfsexp.exe", NULL, 0, 0 },
    { L"tfsexp.exe", NULL, ERROR_FILE_NOT_FOUND, 0 },
    { L"C:\\tfsnone.exe", NULL, ERROR_FILE_NOT_FOUND, 0 },
    { L"C:\\ProgramData\\Tfs", NULL, ERROR_ACCESS_DENIED, 1 },   /* a folder, without arguments */
    { L"\"C:/windows/temp/tfsexp.exe\"", NULL, 0, 0 },
};
static void part_expand(void)
{
    HKEY k; WCHAR v[] = L"%ProgramData%\\Tfs", root[] = L"C:\\ProgramData", bin[] = L"%TfsRoot%\\Tfs";
    limit(20000);
    CreateDirectoryW(L"C:\\windows\\temp", NULL);
    CHECK(CreateDirectoryW(L"C:\\Program Files\\Tfs Exp", NULL) && CreateDirectoryW(L"C:\\ProgramData\\Tfs", NULL), "directories");
    CHECK(CopyFileW(self, L"C:\\windows\\temp\\tfsexp.exe", FALSE) && CopyFileW(self, L"C:\\Program Files\\Tfs Exp\\tfsexp.exe", FALSE) &&
          CopyFileW(self, L"C:\\ProgramData\\Tfs\\tfsexp.exe", FALSE), "copies");
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0, KEY_SET_VALUE, &k) &&
          !RegSetValueExW(k, L"TfsDir", 0, REG_EXPAND_SZ, (BYTE *)v, sizeof v) && !RegSetValueExW(k, L"TfsRaw", 0, REG_SZ, (BYTE *)v, sizeof v) &&
          !RegSetValueExW(k, L"TfsBin", 0, REG_EXPAND_SZ, (BYTE *)bin, sizeof bin) && !RegSetValueExW(k, L"TfsRoot", 0, REG_SZ, (BYTE *)root, sizeof root), "variables of the system");
    SetEnvironmentVariableW(L"TfsMine", L"C:\\windows\\temp");
    for (unsigned i = 0; i < ARRAYSIZE(paths); i++) {
        WCHAR name[32], key[64], cmd[3 * MAX_PATH], want[3 * MAX_PATH], txt[3 * MAX_PATH] = L""; static BYTE b[8192]; DWORD n, type = 0, cb = sizeof txt;
        const WCHAR *exe = paths[i].exe, *shown = paths[i].shown ? paths[i].shown : exe;
        if (!wcsncmp(exe, L"%systemroot%", 12)) SetEnvironmentVariableW(L"SystemRoot", L"C:\\nowhere");
        swprintf(name, 32, L"TfsExp%u", i);
        swprintf(cmd, 3 * MAX_PATH, paths[i].alone ? L"%ls" : L"%ls svc run %ls", exe, dir);
        swprintf(want, 3 * MAX_PATH, paths[i].alone ? L"%ls" : L"%ls svc run %ls", shown, dir);
        SC_HANDLE h = CreateServiceW(scm, name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
        CHECK(h, "create %ls", exe);
        BOOL ok = QueryServiceConfigW(h, (QUERY_SERVICE_CONFIGW *)b, sizeof b, &n);
        CHECK(ok && !wcscmp(((QUERY_SERVICE_CONFIGW *)b)->lpBinaryPathName, want), "%ls: QueryServiceConfig gives %ls", exe, ok ? ((QUERY_SERVICE_CONFIGW *)b)->lpBinaryPathName : L"nothing");
        swprintf(key, 64, L"SYSTEM\\CurrentControlSet\\Services\\%ls", name);
        CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ImagePath", RRF_RT_ANY | RRF_NOEXPAND, &type, txt, &cb) && type == REG_EXPAND_SZ && !wcscmp(txt, cmd), "ImagePath: type %lu, %ls", type, txt);
        SetLastError(0);
        ok = StartServiceW(h, 0, NULL); n = ok ? 0 : GetLastError();
        CHECK(ok == !paths[i].err && n == paths[i].err, "StartService of %ls: error %lu, not %lu", exe, n, paths[i].err);
        if (ok && reach(h, SERVICE_RUNNING)) stop(h);
        CloseServiceHandle(h);
    }
    FAILS(CreateServiceW(scm, L"TfsExpNone", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"", NULL, NULL, NULL, NULL, NULL), ERROR_INVALID_PARAMETER);
}

/* ---- a process that stays after SERVICE_STOPPED ---- */
static void part_linger(void)
{
    limit(20000);
    SC_HANDLE a = make(L"TfsLinger", L"linger"), b = make(L"TfsLinger2", L"linger");
    CHECK(StartServiceW(a, 0, NULL) && starts(L"linger", 1), "start");
    stop(a);
    CHECK(StartServiceW(a, 0, NULL) && starts(L"linger", 2), "a second process");   /* (its state file names this one now) */
    stop(a);
    CHECK(StartServiceW(b, 0, NULL) && starts(L"linger", 3), "start");
    stop(b);
    CHECK(DeleteService(b) && CloseServiceHandle(b), "delete");   /* (it has no state file any more) */
}

/* ---- which controls a service gets ---- */
/* q1440.control.* of Windows 11 26100 (run 24, sweep377, the same on x64 and x86): the errors of the calls below for a service in
 * this state that accepts these controls and reports nothing more, whatever it is told. After a STOP that it got, the next is 1061 */
static const DWORD ctl_codes[] = { SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PAUSE, SERVICE_CONTROL_CONTINUE, SERVICE_CONTROL_PARAMCHANGE, 128, 255, 256, 0, 7,
                                   SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STOP };
static const struct { DWORD state, accepts, err[ARRAYSIZE(ctl_codes)], ex_stop, start; } controls[] = {
    /*          INTERR PAUSE CONT PARAM  128   255  256  0   7   SHUTD STOP  again  Ex   StartService */
    { 2, 0, {     0, 1061, 1061, 1061, 1061, 1061, 87, 87, 1061, 87, 1052, 1052 }, 1052, 1056 },
    { 2, 1, {     0, 1061, 1061, 1061, 1061, 1061, 87, 87, 1061, 87,    0, 1061 }, 1061, 1056 },
    { 3, 0, {  1061, 1061, 1061, 1061, 1061, 1061, 87, 87, 1061, 87, 1061, 1061 }, 1061, 1056 },
    { 3, 1, {  1061, 1061, 1061, 1061, 1061, 1061, 87, 87, 1061, 87, 1061, 1061 }, 1061, 1056 },
    { 4, 0, {     0, 1052, 1052, 1052,    0,    0, 87, 87, 1052, 87, 1052, 1052 }, 1052, 1056 },
    { 4, 1, {     0, 1052, 1052, 1052,    0,    0, 87, 87, 1052, 87,    0, 1061 }, 1061, 1056 },
    { 4, 3, {     0,    0,    0, 1052,    0,    0, 87, 87, 1052, 87,    0, 1061 }, 1061, 1056 },
    { 5, 1, {     0, 1052, 1052, 1052,    0,    0, 87, 87, 1052, 87,    0, 1061 }, 1061, 1056 },
    { 6, 1, {     0, 1052, 1052, 1052,    0,    0, 87, 87, 1052, 87,    0, 1061 }, 1061, 1056 },
    { 7, 0, {     0, 1052, 1052, 1052,    0,    0, 87, 87, 1052, 87, 1052, 1052 }, 1052, 1056 },
    { 7, 3, {     0,    0,    0, 1052,    0,    0, 87, 87, 1052, 87,    0, 1061 }, 1061, 1056 },
    { 1, 0, {  1062, 1062, 1062, 1062, 1062, 1062, 87, 87, 1062, 87, 1062, 1062 }, 1062, 0 },
};
static BOOL reach_as(SC_HANDLE h, DWORD state, DWORD accepts)
{
    for (int i = 0; i < 1000; i++) { SERVICE_STATUS_PROCESS s = query(h); if (s.dwCurrentState == state && s.dwControlsAccepted == accepts) return TRUE; Sleep(10); }
    return FALSE;
}
static void end(SC_HANDLE h)   /* a service that takes no STOP */
{
    HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, query(h).dwProcessId);
    CHECK(p && TerminateProcess(p, 3) && reach(h, SERVICE_STOPPED), "end");
    CloseHandle(p);
}
static void part_controls(void)
{
    limit(20000);
    for (unsigned i = 0; i < ARRAYSIZE(controls); i++) {
        const DWORD state = controls[i].state, accepts = controls[i].accepts;
        WCHAR name[32], how[8]; SERVICE_CONTROL_STATUS_REASON_PARAMSW r = { 0 };
        swprintf(name, 32, L"TfsControl%u", i);
        swprintf(how, 8, L"as%lu%lu", state == 1 ? 4 : state, accepts);
        SC_HANDLE h = make(name, how);
        if (state != 1) CHECK(StartServiceW(h, 0, NULL) && starts(name, 1) && reach_as(h, state, accepts), "start %ls", how);
        for (unsigned k = 0; k < ARRAYSIZE(ctl_codes); k++) {
            SERVICE_STATUS s = { 0 };
            SetLastError(0);
            const BOOL ok = ControlService(h, ctl_codes[k], &s); const DWORD e = ok ? 0 : GetLastError(), want = controls[i].err[k];
            CHECK(ok == !want && e == want, "state %lu, accepts %lu: call %u, control %lu: error %lu, not %lu", state, accepts, k, ctl_codes[k], e, want);
            CHECK(want == 87 ? !s.dwCurrentState && !s.dwControlsAccepted : s.dwCurrentState == state && s.dwControlsAccepted == accepts,
                  "state %lu, accepts %lu: control %lu gives state %lu, accepts %lu", state, accepts, ctl_codes[k], s.dwCurrentState, s.dwControlsAccepted);
        }
        r.dwReason = SERVICE_STOP_REASON_FLAG_PLANNED | SERVICE_STOP_REASON_MAJOR_OPERATINGSYSTEM | 4;
        FAILS(ControlServiceExW(h, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, &r), controls[i].ex_stop);
        CHECK(r.ServiceStatus.dwCurrentState == state, "ControlServiceEx: state %lu, not %lu", r.ServiceStatus.dwCurrentState, state);
        if (controls[i].start) FAILS(StartServiceW(h, 0, NULL), controls[i].start);
        else CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start again");
        end(h);
    }
}
/* the same while a real one starts and stops */
static void part_pending(void)
{
    SERVICE_STATUS s = { 0 };
    limit(20000);
    SC_HANDLE h = make(L"TfsSlow", L"slow");
    CHECK(StartServiceW(h, 0, NULL) && starts(L"TfsSlow", 1) && reach(h, SERVICE_START_PENDING), "start");
    FAILS(ControlService(h, SERVICE_CONTROL_STOP, &s), ERROR_INVALID_SERVICE_CONTROL);   /* START_PENDING.accepts_0: STOP=0/1052(2,0) */
    CHECK(s.dwCurrentState == SERVICE_START_PENDING, "state %lu", s.dwCurrentState);
    FAILS(ControlService(h, SERVICE_CONTROL_PAUSE, &s), ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    log_line(L"run", "go");
    CHECK(reach(h, SERVICE_RUNNING), "run");
    FAILS(ControlService(h, SERVICE_CONTROL_PAUSE, &s), ERROR_INVALID_SERVICE_CONTROL);
    CHECK(ControlService(h, SERVICE_CONTROL_STOP, &s) && reach(h, SERVICE_STOP_PENDING), "stop");
    FAILS(ControlService(h, SERVICE_CONTROL_STOP, &s), ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    CHECK(s.dwCurrentState == SERVICE_STOP_PENDING, "state %lu", s.dwCurrentState);
    log_line(L"end", "go");
    CHECK(reach(h, SERVICE_STOPPED), "end");
}

/* ---- DeleteService ---- */
/* its page: "The database entry is not removed until all open handles to the service have been closed by calls to the
 * CloseServiceHandle function, and the service is not running"; CreateService page: ERROR_SERVICE_MARKED_FOR_DELETE until then */
static void there(const WCHAR *name)   /* marked, still in the database */
{
    WCHAR txt[MAX_PATH * 3]; SC_HANDLE h;
    FAILS(CreateServiceW(scm, name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL), ERROR_SERVICE_MARKED_FOR_DELETE);
    CHECK(reg_text(name, L"ImagePath", txt, sizeof txt), "%ls: its key is gone", name);
    h = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    CHECK(h, "open %ls", name);
    if (!h) return;
    /* q1440.del.another_handle, .START_PENDING, .while_it_runs of Windows 11 26100 (run 24, sweep377), "by the other handle", in each
     * state: QueryServiceConfig=1/0 StartService=0/1058 ChangeServiceConfig=0/1072 ChangeServiceConfig2=0/1072 ControlService=1/0
     * (stopped: 0/1062) QueryServiceObjectSecurity=1/0 EnumDependentServices=1/0 DeleteService=0/1072 */
    static BYTE b[8192]; DWORD n, late = 0; SERVICE_STATUS s;
    CHECK(QueryServiceConfigW(h, (QUERY_SERVICE_CONFIGW *)b, sizeof b, &n), "QueryServiceConfig");
    FAILS(StartServiceW(h, 0, NULL), ERROR_SERVICE_DISABLED);
    FAILS(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"q"), ERROR_SERVICE_MARKED_FOR_DELETE);
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &late), ERROR_SERVICE_MARKED_FOR_DELETE);
    if (query(h).dwCurrentState == SERVICE_STOPPED) FAILS(ControlService(h, SERVICE_CONTROL_INTERROGATE, &s), ERROR_SERVICE_NOT_ACTIVE);
    else CHECK(ControlService(h, SERVICE_CONTROL_INTERROGATE, &s), "ControlService");
    CHECK(QueryServiceObjectSecurity(h, DACL_SECURITY_INFORMATION, b, sizeof b, &n), "QueryServiceObjectSecurity");
    CHECK(EnumDependentServicesW(h, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)b, sizeof b, &n, &n), "EnumDependentServices");
    FAILS(DeleteService(h), ERROR_SERVICE_MARKED_FOR_DELETE);
    CloseServiceHandle(h);
}
static void gone(const WCHAR *name)
{
    WCHAR txt[MAX_PATH * 3];
    FAILS(OpenServiceW(scm, name, SERVICE_QUERY_STATUS), ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(!reg_text(name, L"ImagePath", txt, sizeof txt), "%ls: its key is left", name);
    SC_HANDLE h = make(name, L"run");   /* the name is free */
    CHECK(h && DeleteService(h) && CloseServiceHandle(h), "delete");
}
static void part_deleted(BOOL second)
{
    WCHAR txt[MAX_PATH * 3];
    limit(20000);
    if (second) {   /* the next session: TfsDelRun ran until the end of the last one, TfsDelLeft's handle was never closed */
        CHECK(!reg_text(L"TfsDelRun", L"ImagePath", txt, sizeof txt), "the end of the session leaves the key of a deleted service");
        gone(L"TfsDelRun");
        gone(L"TfsDelLeft");
        return;
    }
    /* it runs, no handle is left; then a handle is left, and it has stopped */
    SC_HANDLE h = make(L"TfsDel", L"run");
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    DWORD pid = query(h).dwProcessId;
    CHECK(DeleteService(h) && CloseServiceHandle(h), "delete");
    there(L"TfsDel");
    CHECK((h = OpenServiceW(scm, L"TfsDel", SERVICE_ALL_ACCESS)) && query(h).dwCurrentState == SERVICE_RUNNING && query(h).dwProcessId == pid, "still the one that runs");
    if (h) { stop(h); there(L"TfsDel"); CloseServiceHandle(h); }
    gone(L"TfsDel");
    h = make(L"TfsDel", L"as20");   /* it starts */
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"Tfs display") &&
          StartServiceW(h, 0, NULL) && DeleteService(h), "delete");
    there(L"TfsDel");
    SC_HANDLE same = CreateServiceW(scm, L"TfsSame", L"Tfs display", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
    CHECK(same && DeleteService(same) && CloseServiceHandle(same), "CreateService(same display name)");
    end(h);
    there(L"TfsDel");
    CHECK(CloseServiceHandle(h), "close");
    gone(L"TfsDel");
    /* no handle: its own report ends it (code 201), or the end of its process */
    for (int crash = 0; crash < 2; crash++) {
        h = make(L"TfsDel", L"run"); SC_HANDLE st = OpenServiceW(scm, L"TfsDel", SERVICE_ALL_ACCESS);
        CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
        HANDLE p = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, query(h).dwProcessId); SERVICE_STATUS s;
        CHECK(DeleteService(h) && CloseServiceHandle(h), "delete");
        if (!crash) CHECK(ControlService(st, 201, &s), "stop later");
        CloseServiceHandle(st);
        if (crash) TerminateProcess(p, 3);
        CHECK(p && !WaitForSingleObject(p, 10000), "its process ends");
        if (!crash) CHECK(!reg_text(L"TfsDel", L"ImagePath", txt, sizeof txt), "it has stopped, its key is left");
        gone(L"TfsDel");
        CloseHandle(p);
    }
    /* another program has the handle, and ends without closing it */
    WCHAR cmd[3 * MAX_PATH]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    h = make(L"TfsDelHeld", L"run");
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" deleted-hold %ls", self, dir);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && starts(L"held", 1), "the holder");
    CHECK(DeleteService(h) && CloseServiceHandle(h), "delete");
    there(L"TfsDelHeld");
    TerminateProcess(pi.hProcess, 3); WaitForSingleObject(pi.hProcess, 10000);
    gone(L"TfsDelHeld");
    /* for the next session */
    h = make(L"TfsDelRun", L"run");
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING) && DeleteService(h) && CloseServiceHandle(h), "TfsDelRun");
    CHECK(DeleteService(make(L"TfsDelLeft", L"run")), "TfsDelLeft");
}
/* the script takes the database's lock (scm.lock) at "<name>-hold", replaces the service's file once this program waits for it
 * ("<name>-go") and lets go: what was read before the wait does not count any more */
static void held(const WCHAR *name)
{
    WCHAR l[64];
    swprintf(l, 64, L"%ls-hold", name); log_line(l, "");
    swprintf(l, 64, L"%ls-held", name); CHECK(starts(l, 1), "the lock is held");
    swprintf(l, 64, L"%ls-go", name); log_line(l, "");
}
static void part_deleted_again(void)
{
    WCHAR txt[MAX_PATH * 3];
    limit(20000);
    /* another program finishes the deletion and creates the service again while CloseServiceHandle waits */
    SC_HANDLE h = make(L"TfsAgain", L"run");
    CHECK(DeleteService(h), "delete");
    held(L"TfsAgain");
    CHECK(CloseServiceHandle(h), "close");
    h = OpenServiceW(scm, L"TfsAgain", SERVICE_ALL_ACCESS);
    CHECK(h, "the new service was deleted with the old one's mark");
    CHECK(reg_text(L"TfsAgain", L"ImagePath", txt, sizeof txt), "its key");
    if (h) { CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start"); stop(h); }
    /* another program changes its command line ("run" to "paused") while StartService waits */
    h = make(L"TfsChanged", L"run");
    held(L"TfsChanged");
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_PAUSED), "the old command line runs: state %lu", query(h).dwCurrentState);
    stop(h);
}

int main(void)
{
    int argc;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc < 3) { printf("usage: test_fix_services_1440 <part> <dir>\n"); return 2; }
    if (!wcscmp(argv[1], L"svc")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)L"", service_main }, { NULL, NULL } };
        what = argv[2];
        wcscpy(dir, argv[3]);
        BOOL ran = StartServiceCtrlDispatcherW(table);
        if (!wcscmp(what, L"linger")) Sleep(120000);   /* a thread that hangs: the process does not end */
        return ran ? 0 : 1;
    }
    wcscpy(dir, argv[2]);
    if (!wcscmp(argv[1], L"failcmd")) {
        char t[128];
        sprintf(t, "%ls admin=%d", argc > 3 ? argv[3] : L"", OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE) != NULL);
        log_line(L"failcmd", t);
        return 0;
    }
    if (!wcscmp(argv[1], L"failsleep")) {
        char t[32];
        sprintf(t, "%lu", linux_id(GetCurrentProcessId()));
        log_line(argc > 3 ? argv[3] : L"sleep", t);   /* (a file each: two that append at the same time can lose a line, as on Windows) */
        Sleep(120000);
        return 0;
    }
    if (!wcscmp(argv[1], L"launch")) { LoadLibraryW(L"d3d11.dll"); what = L"launch"; failsleep(); return fails; }   /* a task that starts a program and ends */
    if (!wcscmp(argv[1], L"where")) return where(argv[3]);
    if (!wcscmp(argv[1], L"outsider")) return outsider(argv[3]);
    if (!wcscmp(argv[1], L"family")) return family(argv[3]);
    if (!wcscmp(argv[1], L"kid")) { where(argv[3]); return !relative(L"where", argv[3], L"grandchild", 0, NULL); }
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "SCM");
    sess_mutex = CreateMutexW(NULL, FALSE, L"TfsSessMutex"); sess_mutex_g = CreateMutexW(NULL, FALSE, L"Global\\TfsSessMutexG");
    if (!wcscmp(argv[1], L"racechild")) {
        go = CreateEventW(NULL, FALSE, FALSE, L"TfsGo"); done = CreateEventW(NULL, FALSE, FALSE, L"TfsDone");
        SetEvent(done);
        return race_child(40);
    }
    go = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!wcscmp(argv[1], L"disk") || !wcscmp(argv[1], L"disk2")) part_disk(argv[1][4] != 0);
    else if (!wcscmp(argv[1], L"config") || !wcscmp(argv[1], L"config2")) part_config(argv[1][6] != 0);
    else if (!wcscmp(argv[1], L"race")) part_race();
    else if (!wcscmp(argv[1], L"actions")) part_actions();
    else if (!wcscmp(argv[1], L"wait")) part_wait();
    else if (!wcsncmp(argv[1], L"quiet", 5)) {   /* quiet-<mask>: which of the five are measured; quiet2: after them, in the next session */
        if (argv[1][5] == '-') measured = _wtoi(argv[1] + 6);
        part_quiet(argv[1][5] == '2');
    }
    else if (!wcsncmp(argv[1], L"old", 3)) part_old(argv[1][3] != 0);
    else if (!wcscmp(argv[1], L"early")) part_early();
    else if (!wcscmp(argv[1], L"last")) part_last();
    else if (!wcsncmp(argv[1], L"look", 4)) part_look(argv[1] + 4);
    else if (!wcsncmp(argv[1], L"list", 4)) part_list(argv[1][4] != 0);
    else if (!wcscmp(argv[1], L"wmi")) wmi_grown();
    else if (!wcsncmp(argv[1], L"stay-", 5)) {   /* stay-[service]: starts it, and keeps the session until the script says "over" */
        SC_HANDLE h = argv[1][5] ? make(argv[1] + 5, L"run") : NULL;
        CHECK(!argv[1][5] || (h && StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING)), "start");
        log_line(L"stays", "here");
        CHECK(starts(L"over", 1), "over");
    }
    else if (!wcscmp(argv[1], L"parent")) part_parent();
    else if (!wcscmp(argv[1], L"tasks")) part_tasks();
    else if (!wcscmp(argv[1], L"stays")) part_stays();
    else if (!wcscmp(argv[1], L"expand")) part_expand();
    else if (!wcscmp(argv[1], L"linger")) part_linger();
    else if (!wcscmp(argv[1], L"pending")) part_pending();
    else if (!wcscmp(argv[1], L"controls")) part_controls();
    else if (!wcscmp(argv[1], L"deleted") || !wcscmp(argv[1], L"deleted2")) part_deleted(argv[1][7] != 0);
    else if (!wcscmp(argv[1], L"deleted-again")) part_deleted_again();
    else if (!wcscmp(argv[1], L"deleted-hold")) { limit(20000); CHECK(OpenServiceW(scm, L"TfsDelHeld", SERVICE_QUERY_STATUS), "hold"); log_line(L"held", "here"); Sleep(INFINITE); }
    else if (!wcsncmp(argv[1], L"undo", 4)) part_undo(argv[1][4] - L'0');
    else if (!wcsncmp(argv[1], L"held-", 5)) part_held(argv[1] + 5);
    else if (!wcscmp(argv[1], L"sched")) { SC_HANDLE h = OpenServiceW(scm, L"Schedule", SERVICE_START); CHECK(h && StartServiceW(h, 0, NULL), "start"); }
    else if (!wcscmp(argv[1], L"down")) {
        SC_HANDLE h = OpenServiceW(scm, L"TfsUp", SERVICE_ALL_ACCESS);
        CHECK(h && query(h).dwCurrentState == SERVICE_RUNNING, "the service was stopped while this program was loading: state %lu", query(h).dwCurrentState);
        if (h && query(h).dwCurrentState == SERVICE_RUNNING) stop(h);
    } else if (!wcscmp(argv[1], L"stayed")) {
        SC_HANDLE h = OpenServiceW(scm, L"TfsStays", SERVICE_ALL_ACCESS);
        CHECK(h && query(h).dwCurrentState == SERVICE_RUNNING, "the service was stopped while a task's program ran: state %lu", query(h).dwCurrentState);
    } else { printf("FAIL: no part %ls\n", argv[1]); return 2; }
    printf(fails ? "TFS %ls: %d failures\n" : "TFS %ls OK\n", argv[1], fails);
    return fails != 0;
}
