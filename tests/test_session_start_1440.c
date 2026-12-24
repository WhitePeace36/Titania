/* Wave 1440, the start of a session: services that depend on others, answers of the service control manager, and what the end
 * of a session leaves. Each part is a run of its own ("Z:<dir>": a directory for the services' logs):
 *   depend   StartService starts what the service depends on first (SV-1)
 *   answers  recorded answers (SV-9, LV-1), a thread ended in a service notification (LOCK-13)
 *   up, helper, boot: with tests/session_start_1440.sh (PLK-1, SV-12)
 * Windows data (10.0.26100): win-26100-q1440 run14 sweep146 (questions 95, 122) and own-tests/classified.tsv, at the checks.
 * The error of a dependency (1068) is from Microsoft's StartService page, not recorded. */
#include <windows.h>
#include <winsvc.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; printf("FAIL line %d: %s (error %lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define FAILS(call, want) do { SetLastError(0xdeadbeef); BOOL ok_ = (call) != 0; DWORD g_ = GetLastError(); \
    if (ok_ || g_ != (want)) { fails++; printf("FAIL line %d: %s: %s, error %lu, not %lu\n", __LINE__, #call, ok_ ? "succeeded" : "failed", g_, (DWORD)(want)); fflush(stdout); } } while (0)

static WCHAR self[MAX_PATH], dir[MAX_PATH];
static const WCHAR *what;
static SC_HANDLE scm;
static DWORD WINAPI watchdog(void *ms) { Sleep((DWORD)(ULONG_PTR)ms); printf("FAIL: a call hangs\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 9); return 0; }

/* every service writes "+name" when its ServiceMain begins and "=name" right before it reports RUNNING */
static void note(const char *mark, const WCHAR *name)
{
    WCHAR p[MAX_PATH]; char l[128]; DWORD n;
    swprintf(p, MAX_PATH, L"%ls\\order.log", dir);
    HANDLE f = CreateFileW(p, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    WriteFile(f, l, (DWORD)sprintf(l, "%s%ls ", mark, name), &n, NULL);
    CloseHandle(f);
}
static const char *order(void)   /* what was written since the last call */
{
    static char b[4096]; static DWORD at; WCHAR p[MAX_PATH]; DWORD n = 0;
    swprintf(p, MAX_PATH, L"%ls\\order.log", dir);
    HANDLE f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    SetFilePointer(f, (LONG)at, NULL, FILE_BEGIN);
    ReadFile(f, b, sizeof b - 1, &n, NULL);
    CloseHandle(f);
    b[n] = 0; at += n;
    return b;
}
static SERVICE_STATUS_HANDLE sh;
static HANDLE stop_ev;
static void report(DWORD state, DWORD exit)
{
    SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING || state == SERVICE_PAUSED ? SERVICE_ACCEPT_STOP : 0, exit, 0, 0, 0 };
    SetServiceStatus(sh, &s);
}
static DWORD WINAPI handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == 200) TerminateProcess(GetCurrentProcess(), 7);
    if (code == 201) report(SERVICE_PAUSED, 0);
    if (code == SERVICE_CONTROL_STOP) SetEvent(stop_ev);
    return NO_ERROR;
}
static BOOL run_self(const WCHAR *mode, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[3 * MAX_PATH]; STARTUPINFOW si = { sizeof si };
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" %ls %ls", self, mode, dir);
    return CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}
static void WINAPI service_main(DWORD argc, WCHAR **argv)
{
    PROCESS_INFORMATION pi; (void)argc;
    sh = RegisterServiceCtrlHandlerExW(argv[0], handler, NULL);
    stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    note("+", argv[0]);
    if (!wcscmp(what, L"fails")) { report(SERVICE_STOPPED, ERROR_ACCESS_DENIED); return; }
    if (!wcscmp(what, L"slow")) { report(SERVICE_START_PENDING, 0); Sleep(250); }
    if (!wcscmp(what, L"hang")) { report(SERVICE_START_PENDING, 0); Sleep(1500); TerminateProcess(GetCurrentProcess(), 7); }
    if (!wcscmp(what, L"helper")) run_self(L"sleep", &pi);
    note("=", argv[0]);
    report(SERVICE_RUNNING, 0);
    WaitForSingleObject(stop_ev, INFINITE);
    report(SERVICE_STOPPED, 0);
}
static SC_HANDLE make(const WCHAR *name, const WCHAR *how, DWORD start, const WCHAR *group, const WCHAR *deps)
{
    WCHAR cmd[3 * MAX_PATH];
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svc %ls %ls", self, how, dir);
    SC_HANDLE h = CreateServiceW(scm, name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, start, SERVICE_ERROR_NORMAL, cmd, group, NULL, deps, NULL, NULL);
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
    for (int i = 0; i < 300; i++) { if (query(h).dwCurrentState == state) return TRUE; Sleep(10); }
    return FALSE;
}
static void depend(void)
{
    SERVICE_STATUS st;
    SC_HANDLE a = make(L"TssA", L"run", SERVICE_DEMAND_START, NULL, L"TssB\0TssC\0"), b = make(L"TssB", L"run", SERVICE_DEMAND_START, NULL, NULL),
              c = make(L"TssC", L"run", SERVICE_DEMAND_START, NULL, L"TssD\0"), d = make(L"TssD", L"slow", SERVICE_DEMAND_START, NULL, NULL);
    CHECK(StartServiceW(a, 0, NULL), "the first of a chain");
    CHECK(reach(a, SERVICE_RUNNING), "state %lu", query(a).dwCurrentState);
    CHECK(query(b).dwCurrentState == SERVICE_RUNNING && query(c).dwCurrentState == SERVICE_RUNNING && query(d).dwCurrentState == SERVICE_RUNNING, "what it depends on runs");
    const char *o = order();
    CHECK(!strcmp(o, "+TssB =TssB +TssD =TssD +TssC =TssC +TssA =TssA "), "%s", o);   /* TssD reports RUNNING late: TssC waits for it */

    /* the dependency fails, is disabled, has no program */
    SC_HANDLE f = make(L"TssFails", L"fails", SERVICE_DEMAND_START, NULL, NULL), f1 = make(L"TssF1", L"run", SERVICE_DEMAND_START, NULL, L"TssFails\0");
    FAILS(StartServiceW(f1, 0, NULL), ERROR_SERVICE_DEPENDENCY_FAIL);
    CHECK(!strcmp(o = order(), "+TssFails "), "%s", o);
    CHECK(query(f1).dwCurrentState == SERVICE_STOPPED, "not started");
    CHECK(ChangeServiceConfigW(f, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "disable");
    FAILS(StartServiceW(f1, 0, NULL), ERROR_SERVICE_DEPENDENCY_FAIL);
    CHECK(ChangeServiceConfigW(f, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, L"C:\\tss\\none.exe", NULL, NULL, NULL, NULL, NULL, NULL), "no program");
    FAILS(StartServiceW(f1, 0, NULL), ERROR_SERVICE_DEPENDENCY_FAIL);
    CHECK(!strcmp(o = order(), ""), "%s", o);

    /* a load order group: one running member is enough, all are tried */
    SC_HANDLE g1 = make(L"TssG1", L"fails", SERVICE_DEMAND_START, L"TssGroup", NULL), g2 = make(L"TssG2", L"run", SERVICE_DEMAND_START, L"TssGroup", NULL),
              g = make(L"TssG", L"run", SERVICE_DEMAND_START, NULL, L"+TssGroup\0");
    CHECK(StartServiceW(g, 0, NULL) && reach(g, SERVICE_RUNNING) && query(g2).dwCurrentState == SERVICE_RUNNING, "a group");
    CHECK(!strcmp(o = order(), "+TssG1 +TssG2 =TssG2 +TssG =TssG "), "%s", o);
    SC_HANDLE only = make(L"TssOnly", L"fails", SERVICE_DEMAND_START, L"TssBadGroup", NULL), g3 = make(L"TssG3", L"run", SERVICE_DEMAND_START, NULL, L"+TssBadGroup\0");
    FAILS(StartServiceW(g3, 0, NULL), ERROR_SERVICE_DEPENDENCY_FAIL);

    /* Windows' own: one that is stopped is started; one that is no entry of Titania's list is there on every Windows */
    SC_HANDLE sp = OpenServiceW(scm, L"stisvc", SERVICE_QUERY_STATUS), s = make(L"TssSys", L"run", SERVICE_DEMAND_START, NULL, L"RpcSs\0stisvc\0BFE\0LanmanServer\0");
    CHECK(StartServiceW(s, 0, NULL) && reach(s, SERVICE_RUNNING), "Windows' services");
    CHECK(query(sp).dwCurrentState == SERVICE_RUNNING, "stisvc");

    /* what Titania has no program or no entry for does not hold a service up: a driver, a group of drivers, a service in
     * svchost.exe, names of Windows. A paused one counts as running */
    SC_HANDLE drv = CreateServiceW(scm, L"TssDrv", NULL, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\tss\\tssdrv.sys", L"TssDrivers", NULL, NULL, NULL, NULL),
              host = CreateServiceW(scm, L"TssHost", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\svchost.exe -k tss", NULL, NULL, NULL, NULL, NULL),
              r = make(L"TssRow", L"run", SERVICE_DEMAND_START, NULL, NULL);
    CHECK(drv && host, "CreateService");
    CHECK(ControlService(b, 201, &st) && query(b).dwCurrentState == SERVICE_PAUSED, "pause");
    order();
    static const WCHAR *const rows[] = { L"TssDrv\0", L"+TssDrivers\0", L"TssHost\0", L"WlanSvc\0msiserver\0", L"TssB\0" };
    for (int i = 0; i < (int)(sizeof rows / sizeof *rows); i++) {
        CHECK(ChangeServiceConfigW(r, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, rows[i], NULL, NULL, NULL), "%ls", rows[i]);
        BOOL ok = StartServiceW(r, 0, NULL);
        CHECK(ok, "depends on %ls", rows[i]);
        if (!ok) continue;
        CHECK(reach(r, SERVICE_RUNNING) && !strcmp(o = order(), "+TssRow =TssRow "), "%ls: %s", rows[i], o);
        CHECK(ControlService(r, SERVICE_CONTROL_STOP, &st) && reach(r, SERVICE_STOPPED), "stop, %ls", rows[i]);
    }

    SC_HANDLE all[] = { a, b, c, d, f1, f, r, drv, host, g, g1, g2, g3, only, s };
    for (int i = 0; i < (int)(sizeof all / sizeof *all); i++) { if (query(all[i]).dwCurrentState != SERVICE_STOPPED) ControlService(all[i], SERVICE_CONTROL_STOP, &st); CHECK(reach(all[i], SERVICE_STOPPED), "stop %d", i); CHECK(DeleteService(all[i]), "delete %d", i); CloseServiceHandle(all[i]); }
}

static HANDLE in_callback;
static void CALLBACK ends_its_thread(void *p) { (void)p; SetEvent(in_callback); TerminateThread(GetCurrentThread(), 5); }
static SC_HANDLE watched;
static DWORD WINAPI watcher(void *p) { (void)p; static struct { DWORD version; PFN_SC_NOTIFY_CALLBACK cb; void *rest[16]; } n = { 2, ends_its_thread };
    CHECK(!NotifyServiceStatusChangeW(watched, SERVICE_NOTIFY_STOPPED, (void *)&n), "notify"); SleepEx(5000, TRUE); return 0; }
static void answers(void)
{
    SC_HANDLE h = make(L"TssAns", L"run", SERVICE_DEMAND_START, NULL, NULL);
    BYTE b[64]; DWORD n = 0; SERVICE_STATUS st;
    /* run14 sweep146: 1024 actions are taken, 1025 and more are 1734 RPC_S_INVALID_BOUND */
    static SC_ACTION acts[10000];
    for (int i = 0; i < 10000; i++) acts[i].Type = SC_ACTION_NONE;
    SERVICE_FAILURE_ACTIONSW fa = { 60, NULL, NULL, 1024, acts };
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), "1024 actions");
    fa.cActions = 1025; FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), 1734);
    fa.cActions = 10000; FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), 1734);
    /* the same run: a preferred node that was never set cannot be deleted */
    struct { USHORT node; BOOLEAN del; } pn = { 0, TRUE };
    FAILS(ChangeServiceConfig2W(h, 9 /* SERVICE_CONFIG_PREFERRED_NODE */, &pn), ERROR_FILE_NOT_FOUND);
    pn.del = FALSE; CHECK(ChangeServiceConfig2W(h, 9, &pn), "node 0");
    pn.del = TRUE; CHECK(ChangeServiceConfig2W(h, 9, &pn), "delete it");
    FAILS(ChangeServiceConfig2W(h, 9, &pn), ERROR_FILE_NOT_FOUND);
    /* classified.tsv wave_937.c:299, 302: level 11 is one byte; services.c:130: 10 s for a preshutdown */
    FAILS(QueryServiceConfig2W(h, 11, NULL, 0, &n), ERROR_INSUFFICIENT_BUFFER);
    CHECK(n == 1, "level 11 needs %lu", n);
    memset(b, 0x55, sizeof b); n = 0;
    CHECK(QueryServiceConfig2W(h, 11, b, 1, &n) && n == 1 && b[0] == 0 && b[1] == 0x55, "level 11: %lu bytes, %02x %02x", n, b[0], b[1]);
    CHECK(QueryServiceConfig2W(h, SERVICE_CONFIG_PRESHUTDOWN_INFO, b, 4, &n) && *(DWORD *)b == 10000, "%lu ms", *(DWORD *)b);
    /* run14 sweep146: the service dies in its control handler: 109, then STOPPED with 1067 */
    CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start");
    FAILS(ControlService(h, 200, &st), ERROR_BROKEN_PIPE);
    CHECK(query(h).dwCurrentState == SERVICE_STOPPED && query(h).dwWin32ExitCode == ERROR_PROCESS_ABORTED, "state %lu, exit %lu", query(h).dwCurrentState, query(h).dwWin32ExitCode);

    in_callback = CreateEventW(NULL, FALSE, FALSE, NULL);
    watched = OpenServiceW(scm, L"TssAns", SERVICE_QUERY_STATUS);
    HANDLE t = CreateThread(NULL, 0, watcher, NULL, 0, NULL); DWORD code = 0;
    CHECK(!WaitForSingleObject(in_callback, 3000) && !WaitForSingleObject(t, 3000) && GetExitCodeThread(t, &code) && code == 5, "the callback ends its thread: %lu", code);
    CHECK(CloseServiceHandle(watched), "close");   /* (the watchdog: it does not wait for the ended callback) */
    CHECK(DeleteService(h) && CloseServiceHandle(h), "delete");
}

int main(void)
{
    int argc; WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) return 2;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wcscpy(dir, argv[argc - 1]);
    if (!wcscmp(argv[1], L"svc")) {
        SERVICE_TABLE_ENTRYW t[] = { { (WCHAR *)L"", service_main }, { NULL, NULL } };
        what = argv[2];
        return StartServiceCtrlDispatcherW(t) ? 0 : (int)GetLastError();
    }
    if (!wcscmp(argv[1], L"sleep")) { WCHAR id[32]; swprintf(id, 32, L"helper %lu", linux_id(GetCurrentProcessId())); note("", id); Sleep(8000); return 0; }
    CloseHandle(CreateThread(NULL, 0, watchdog, (void *)20000, 0, NULL));
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!wcscmp(argv[1], L"depend")) depend();
    else if (!wcscmp(argv[1], L"answers")) answers();
    else if (!wcscmp(argv[1], L"up")) { SC_HANDLE h = make(L"TssUp", L"helper", SERVICE_DEMAND_START, NULL, NULL); CHECK(StartServiceW(h, 0, NULL) && reach(h, SERVICE_RUNNING), "start"); }
    else if (!wcscmp(argv[1], L"boot")) { make(L"TssBoot1", L"hang", SERVICE_AUTO_START, NULL, NULL); make(L"TssBoot2", L"run", SERVICE_AUTO_START, NULL, NULL); }
    else if (!wcscmp(argv[1], L"none")) Sleep(300);
    else return 2;
    if (!fails) printf("SESSION START 1440 OK\n");
    return fails != 0;
}
