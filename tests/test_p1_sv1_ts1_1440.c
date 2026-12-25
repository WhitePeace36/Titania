/* Regression test for pre-Hunt-9 SV-1 (stored SERVICE_TRIGGER_INFO evaluation),
 * SV-9 (crash-loop backoff/brake & Win11 refused failure-action parity),
 * LV-1 (QueryServiceConfig/2 & EnumDependentServices buffer/pointer parity),
 * and TS-1/TS-2 (monthly indefinite repetition, SchRpcScheduledRuntimes RPC, schtasks /query). */
#define COBJMACROS
#include <windows.h>
#include <winsvc.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; printf("FAIL line %d: %s (gle=%lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define FAILS(call, want) do { SetLastError(0xdeadbeef); BOOL ok_ = (call) != 0; DWORD g_ = GetLastError(); \
    if (ok_ || g_ != (want)) { fails++; printf("FAIL line %d: %s: ok=%d gle=%lu want=%lu\n", __LINE__, #call, (int)ok_, g_, (DWORD)(want)); fflush(stdout); } } while (0)

static WCHAR self[MAX_PATH], logdir[MAX_PATH];
static SC_HANDLE scm;
static SERVICE_STATUS_HANDLE sh;
static HANDLE stop_ev;
static const WCHAR *svc_mode;

static DWORD WINAPI watchdog(void *ms)
{
    Sleep((DWORD)(ULONG_PTR)ms);
    printf("FAIL: test_p1_sv1_ts1_1440 timed out\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 9);
    return 0;
}

static void log_append(const WCHAR *name, const char *line)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\%ls.log", logdir, name);
    FILE *f = _wfopen(p, L"a");
    if (f) { fprintf(f, "%s\n", line); fclose(f); }
}

static int log_read(const WCHAR *name, ULONGLONG *ticks, int max)
{
    WCHAR p[MAX_PATH]; char buf[256]; int n = 0;
    swprintf(p, MAX_PATH, L"%ls\\%ls.log", logdir, name);
    FILE *f = _wfopen(p, L"r");
    if (!f) return 0;
    while (fgets(buf, sizeof buf, f)) {
        if (ticks && n < max) ticks[n] = _strtoui64(buf, NULL, 10);
        n++;
    }
    fclose(f);
    return n;
}

static void svc_report(DWORD state)
{
    SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0, 0, 0, 0, 0 };
    SetServiceStatus(sh, &s);
}

static DWORD WINAPI svc_handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP) { svc_report(SERVICE_STOP_PENDING); SetEvent(stop_ev); }
    return NO_ERROR;
}

static void WINAPI svc_main(DWORD argc, WCHAR **argv)
{
    (void)argc;
    char line[64];
    sh = RegisterServiceCtrlHandlerExW(argv[0], svc_handler, NULL);
    stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sprintf(line, "%llu", (unsigned long long)GetTickCount64());
    log_append(argv[0], line);
    int run = log_read(argv[0], NULL, 0);
    svc_report(SERVICE_RUNNING);
    if (!wcsncmp(svc_mode, L"crash", 5) && run <= _wtoi(svc_mode + 5))
        TerminateProcess(GetCurrentProcess(), 7);
    WaitForSingleObject(stop_ev, INFINITE);
    svc_report(SERVICE_STOPPED);
}

static SC_HANDLE make_svc(const WCHAR *name, const WCHAR *mode, DWORD start, const WCHAR *deps)
{
    WCHAR cmd[3 * MAX_PATH];
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svc %ls %ls", self, mode, logdir);
    SC_HANDLE h = CreateServiceW(scm, name, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                 start, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, deps, NULL, NULL);
    CHECK(h != NULL, "CreateService(%ls)", name);
    return h;
}

static DWORD query_state(SC_HANDLE h)
{
    SERVICE_STATUS_PROCESS sp = { 0 }; DWORD n = 0;
    return QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &n) ? sp.dwCurrentState : 0;
}

static BOOL wait_state(SC_HANDLE h, DWORD want, DWORD max_ms)
{
    ULONGLONG end = GetTickCount64() + max_ms;
    while (GetTickCount64() < end) {
        if (query_state(h) == want) return TRUE;
        Sleep(15);
    }
    return query_state(h) == want;
}

static void cleanup_svc(SC_HANDLE h)
{
    if (!h) return;
    SERVICE_STATUS st;
    if (query_state(h) != SERVICE_STOPPED) {
        ControlService(h, SERVICE_CONTROL_STOP, &st);
        wait_state(h, SERVICE_STOPPED, 3000);
    }
    DeleteService(h);
    CloseServiceHandle(h);
}

static void set_shutdown_priv(BOOL on)
{
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp = { 1, { { { 0, 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok) &&
          LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid) &&
          AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && !GetLastError(), "SeShutdownPrivilege");
    if (tok) CloseHandle(tok);
}

/* ---- SV-1: stored SERVICE_TRIGGER_INFO evaluation ---- */
typedef struct { DWORD type, action; GUID *subtype; DWORD items; void *data; } svc_trigger_t;
typedef struct { DWORD count; svc_trigger_t *triggers; BYTE *reserved; } svc_trigger_info_t;
static GUID kFirstIpArrival = { 0x4F27F2DE, 0x14E2, 0x430B, { 0xA5, 0x49, 0x7C, 0xD4, 0x8C, 0xBC, 0x82, 0x45 } };

static void test_sv1_triggers(void)
{
    /* Review #1516 finding #3: trigger written during services.exe idle (here == false) window
     * must fire once the session becomes active again (!was && here). */
    svc_trigger_t ts = { 2 /* IP_ADDRESS_AVAILABILITY */, 1 /* START */, &kFirstIpArrival, 0, NULL };
    svc_trigger_info_t tis = { 1, &ts, NULL };
    SC_HANDLE idle_h = OpenServiceW(scm, L"Tp1IdleTrig", SERVICE_ALL_ACCESS);
    if (idle_h) {
        CHECK(ChangeServiceConfig2W(idle_h, SERVICE_CONFIG_TRIGGER_INFO, &tis), "set idle-window trigger");
        CHECK(wait_state(idle_h, SERVICE_RUNNING, 4000), "SV-1 idle-window: trigger did not fire after here=false->true (state=%lu)", query_state(idle_h));
        cleanup_svc(idle_h);
    }

    SC_HANDLE h = make_svc(L"Tp1TrigStart", L"run", SERVICE_DEMAND_START, NULL);
    SC_HANDLE dis = make_svc(L"Tp1TrigDis", L"run", SERVICE_DISABLED, NULL);
    SC_HANDLE hs = make_svc(L"Tp1TrigStop", L"run", SERVICE_DEMAND_START, NULL);
    SC_HANDLE del = make_svc(L"Tp1TrigDel", L"run", SERVICE_DEMAND_START, NULL);
    if (!h || !dis || !hs || !del) { cleanup_svc(h); cleanup_svc(dis); cleanup_svc(hs); cleanup_svc(del); return; }

    /* Configure IP-arrival START trigger on demand-start, disabled, and immediately-deleted services */
    CHECK(ChangeServiceConfig2W(dis, SERVICE_CONFIG_TRIGGER_INFO, &tis), "set trigger on disabled");
    /* Review #1516 finding #2: in-place O_APPEND DeleteService within same coarse st_mtim tick must
     * invalidate stat cache via st_size so marked-for-delete service stays stopped while handle is held. */
    CHECK(ChangeServiceConfig2W(del, SERVICE_CONFIG_TRIGGER_INFO, &tis) && DeleteService(del), "set trigger + immediate DeleteService");
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, &tis), "set start trigger");

    /* services.exe should auto-start Tp1TrigStart without StartServiceW */
    CHECK(wait_state(h, SERVICE_RUNNING, 4000), "SV-1: trigger-start service did not start (state=%lu)", query_state(h));
    CHECK(log_read(L"Tp1TrigStart", NULL, 0) == 1, "SV-1: expected 1 start, got %d", log_read(L"Tp1TrigStart", NULL, 0));

    /* Stopping manually must NOT re-trigger an infinite start loop */
    SERVICE_STATUS st;
    if (query_state(h) == SERVICE_RUNNING) {
        CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st) && wait_state(h, SERVICE_STOPPED, 3000), "stop trigger-started service");
        Sleep(250);
        CHECK(query_state(h) == SERVICE_STOPPED && log_read(L"Tp1TrigStart", NULL, 0) == 1,
              "SV-1: stopped service re-triggered (state=%lu starts=%d)", query_state(h), log_read(L"Tp1TrigStart", NULL, 0));
    }

    /* Disabled & immediately-deleted services must NOT have been started by their triggers */
    CHECK(query_state(dis) == SERVICE_STOPPED && log_read(L"Tp1TrigDis", NULL, 0) == 0,
          "SV-1: disabled service was started by trigger");
    CHECK(query_state(del) == SERVICE_STOPPED && log_read(L"Tp1TrigDel", NULL, 0) == 0,
          "SV-1: immediately-deleted service was started by trigger");

    /* Start Tp1TrigStop manually, then apply a STOP trigger -> services.exe stops it */
    CHECK(StartServiceW(hs, 0, NULL) && wait_state(hs, SERVICE_RUNNING, 3000), "manual start for stop trigger");
    svc_trigger_t tstop = { 2 /* IP_ADDRESS_AVAILABILITY */, 2 /* STOP */, &kFirstIpArrival, 0, NULL };
    svc_trigger_info_t tistop = { 1, &tstop, NULL };
    CHECK(ChangeServiceConfig2W(hs, SERVICE_CONFIG_TRIGGER_INFO, &tistop), "set stop trigger");
    CHECK(wait_state(hs, SERVICE_STOPPED, 4000), "SV-1: trigger-stop service did not stop (state=%lu)", query_state(hs));

    cleanup_svc(h);
    cleanup_svc(dis);
    cleanup_svc(hs);
    CloseServiceHandle(del);
}

/* ---- SV-9: refused failure actions & crash-loop backoff brake ---- */
static void test_sv9_failure_actions(void)
{
    SC_HANDLE h = make_svc(L"Tp1CrashLoop", L"crash7", SERVICE_DEMAND_START, NULL);
    if (!h) return;

    /* Win11 26100 Q95/Q122 (sweep146) refused failure-action error codes */
    SC_ACTION rb = { SC_ACTION_REBOOT, 0 };
    SERVICE_FAILURE_ACTIONSW fa = { 0, NULL, NULL, 1, &rb };
    set_shutdown_priv(FALSE);
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), ERROR_ACCESS_DENIED);
    set_shutdown_priv(TRUE);

    SC_HANDLE nostart = OpenServiceW(scm, L"Tp1CrashLoop", SERVICE_CHANGE_CONFIG);
    CHECK(nostart != NULL, "OpenService without SERVICE_START");
    if (nostart) {
        SC_ACTION rs = { SC_ACTION_RESTART, 0 };
        fa.lpsaActions = &rs;
        FAILS(ChangeServiceConfig2W(nostart, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), ERROR_ACCESS_DENIED);
        CloseServiceHandle(nostart);
    }

    SC_ACTION own_rs = { (SC_ACTION_TYPE)4 /* SC_ACTION_OWN_RESTART */, 0 };
    fa.lpsaActions = &own_rs;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), "type 4 accepted on Win11");

    SC_ACTION bad99 = { (SC_ACTION_TYPE)99, 0 };
    fa.lpsaActions = &bad99;
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), ERROR_INVALID_PARAMETER);

    static SC_ACTION many[1025];
    for (int i = 0; i < 1025; i++) many[i].Type = SC_ACTION_NONE;
    fa.cActions = 1025; fa.lpsaActions = many;
    FAILS(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), 1734 /* RPC_S_INVALID_BOUND */);

    /* Crash-loop backoff brake: 7 immediate crashes with delay=0, reset=0 -> 8th start stays up */
    SC_ACTION loop_act = { SC_ACTION_RESTART, 0 };
    fa.dwResetPeriod = 0; fa.cActions = 1; fa.lpsaActions = &loop_act;
    CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_FAILURE_ACTIONS, &fa), "set crash-loop action");
    CHECK(StartServiceW(h, 0, NULL), "start crash-loop service");

    ULONGLONG ticks[16] = { 0 };
    ULONGLONG end = GetTickCount64() + 5000;
    while (GetTickCount64() < end && log_read(L"Tp1CrashLoop", ticks, 16) < 8) Sleep(20);
    int n = log_read(L"Tp1CrashLoop", ticks, 16);
    CHECK(n == 8, "SV-9: expected 8 starts, got %d", n);
    if (n >= 8) {
        ULONGLONG g6 = ticks[6] - ticks[5];
        ULONGLONG g7 = ticks[7] - ticks[6];
        CHECK(g6 >= 200, "SV-9: 6th rapid crash gap=%llu ms (want >= 200 ms backoff)", (unsigned long long)g6);
        CHECK(g7 >= 400, "SV-9: 7th rapid crash gap=%llu ms (want >= 400 ms backoff)", (unsigned long long)g7);
    }
    CHECK(wait_state(h, SERVICE_RUNNING, 2000), "SV-9: 8th start running");
    cleanup_svc(h);
}

/* ---- LV-1: QueryServiceConfig/2 & EnumDependentServices buffer/pointer parity ---- */
static void test_lv1_sizes_and_ptrs(void)
{
    SC_HANDLE base = make_svc(L"Tp1LvBase", L"run", SERVICE_DEMAND_START, NULL);
    SC_HANDLE dep = make_svc(L"Tp1LvDep", L"run", SERVICE_DEMAND_START, L"Tp1LvBase\0");
    if (!base || !dep) { cleanup_svc(dep); cleanup_svc(base); return; }

    BYTE buf[4096];
    DWORD needW = 0, needA = 0, need2 = 0, cnt = 0;

    /* QueryServiceConfigW/A: NULL pcbBytesNeeded -> ERROR_INVALID_ADDRESS (487) */
    FAILS(QueryServiceConfigW(base, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, NULL), ERROR_INVALID_ADDRESS);
    FAILS(QueryServiceConfigA(base, (QUERY_SERVICE_CONFIGA *)buf, sizeof buf, NULL), ERROR_INVALID_ADDRESS);
    /* NULL buffer with sufficient size -> ERROR_INVALID_ADDRESS (487) */
    FAILS(QueryServiceConfigW(base, NULL, sizeof buf, &needW), ERROR_INVALID_ADDRESS);
    FAILS(QueryServiceConfigA(base, NULL, sizeof buf, &needA), ERROR_INVALID_ADDRESS);
    /* Buffer size parity: QueryServiceConfigA reports same UTF-16 byte size as W */
    FAILS(QueryServiceConfigW(base, NULL, 0, &needW), ERROR_INSUFFICIENT_BUFFER);
    FAILS(QueryServiceConfigA(base, NULL, 0, &needA), ERROR_INSUFFICIENT_BUFFER);
    CHECK(needW > sizeof(QUERY_SERVICE_CONFIGW) && needA == needW, "LV-1: QueryServiceConfig needA=%lu needW=%lu", needA, needW);
    CHECK(QueryServiceConfigA(base, (QUERY_SERVICE_CONFIGA *)buf, needA, &need2) && need2 == needA,
          "LV-1: QueryServiceConfigA exact needA=%lu got=%lu", needA, need2);

    /* QueryServiceConfig2W: NULL buffer with sufficient size -> ERROR_INVALID_ADDRESS (487) */
    FAILS(QueryServiceConfig2W(base, SERVICE_CONFIG_DESCRIPTION, NULL, sizeof buf, &needW), ERROR_INVALID_ADDRESS);

    /* EnumDependentServices: NULL buffer with non-zero size -> ERROR_INVALID_ADDRESS (487) even when 0 dependents */
    FAILS(EnumDependentServicesW(dep, SERVICE_STATE_ALL, NULL, 64, &needW, &cnt), ERROR_INVALID_ADDRESS);
    FAILS(EnumDependentServicesA(dep, SERVICE_STATE_ALL, NULL, 64, &needA, &cnt), ERROR_INVALID_ADDRESS);

    /* EnumDependentServicesA vs W needed-size parity with an installed dependent */
    needW = needA = cnt = 0;
    FAILS(EnumDependentServicesW(base, SERVICE_STATE_ALL, NULL, 0, &needW, &cnt), ERROR_MORE_DATA);
    FAILS(EnumDependentServicesA(base, SERVICE_STATE_ALL, NULL, 0, &needA, &cnt), ERROR_MORE_DATA);
    CHECK(needW > 0 && needA == needW, "LV-1: EnumDependentServices needA=%lu needW=%lu", needA, needW);
    CHECK(EnumDependentServicesA(base, SERVICE_STATE_ALL, (LPENUM_SERVICE_STATUSA)buf, needA, &need2, &cnt) && cnt == 1,
          "LV-1: EnumDependentServicesA exact needA=%lu cnt=%lu", needA, cnt);

    cleanup_svc(dep);
    cleanup_svc(base);
}

/* ---- TS-1 & TS-2: monthly indefinite repetition, SchRpcScheduledRuntimes RPC, schtasks /query ---- */
static ITaskFolder *ts_root;

static IRegisteredTask *ts_reg(const WCHAR *name, const WCHAR *triggers, BOOL task_enabled)
{
    WCHAR xml[4096];
    swprintf(xml, 4096,
             L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
             L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
             L"<Triggers>%ls</Triggers>"
             L"<Settings><Enabled>%ls</Enabled></Settings>"
             L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>",
             triggers, task_enabled ? L"true" : L"false");
    VARIANT empty = { 0 };
    BSTR bn = SysAllocString(name), bx = SysAllocString(xml);
    IRegisteredTask *t = NULL;
    HRESULT hr = ITaskFolder_RegisterTask(ts_root, bn, bx, TASK_CREATE_OR_UPDATE, empty, empty, TASK_LOGON_NONE, empty, &t);
    SysFreeString(bn); SysFreeString(bx);
    CHECK(hr == S_OK && t, "RegisterTask(%ls) hr=%#lx", name, (unsigned long)hr);
    return t;
}

static void ts_del(IRegisteredTask *t, const WCHAR *name)
{
    if (t) IRegisteredTask_Release(t);
    BSTR bn = SysAllocString(name);
    ITaskFolder_DeleteTask(ts_root, bn, 0);
    SysFreeString(bn);
}

typedef struct { uint8_t b[1024]; size_t n; } Wire;
static void wr32(Wire *w, uint32_t v) { while (w->n & 3) w->b[w->n++] = 0; memcpy(w->b + w->n, &v, 4); w->n += 4; }
static const RPC_CLIENT_INTERFACE sch_if = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};

static int rpc_scheduled_runtimes(const WCHAR *path, const SYSTEMTIME *from, const SYSTEMTIME *to,
                                  uint32_t flags, uint32_t want, SYSTEMTIME *first_out, HRESULT *hr_out)
{
    unsigned char *s = NULL;
    RPC_BINDING_HANDLE h = NULL;
    Wire w = { { 0 }, 0 };
    int n = -1;
    *hr_out = E_FAIL;
    if (first_out) memset(first_out, 0, sizeof *first_out);
    if (RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &s) ||
        RpcBindingFromStringBindingA(s, &h) ||
        RpcEpResolveBinding(h, (RPC_IF_HANDLE)&sch_if)) {
        CHECK(0, "SchRpc binding failed");
        return -1;
    }
    RpcStringFreeA(&s);
    uint32_t len = (uint32_t)wcslen(path) + 1;
    wr32(&w, len); wr32(&w, 0); wr32(&w, len);
    memcpy(w.b + w.n, path, len * 2); w.n += len * 2;
    if (from) { wr32(&w, 0x20000); memcpy(w.b + w.n, from, 16); w.n += 16; } else wr32(&w, 0);
    if (to) { wr32(&w, 0x20004); memcpy(w.b + w.n, to, 16); w.n += 16; } else wr32(&w, 0);
    wr32(&w, flags);
    wr32(&w, want);

    RPC_MESSAGE m;
    memset(&m, 0, sizeof m);
    m.Handle = h; m.DataRepresentation = 0x10; m.ProcNum = 15;
    m.BufferLength = (unsigned)w.n; m.RpcInterfaceInformation = (void *)&sch_if;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) { memcpy(m.Buffer, w.b, w.n); st = I_RpcSendReceive(&m); }
    CHECK(st == 0, "SchRpcScheduledRuntimes rpc status=%ld", (long)st);
    if (!st && m.BufferLength >= 8) {
        memcpy(&n, m.Buffer, 4);
        memcpy(hr_out, (char *)m.Buffer + m.BufferLength - 4, 4);
        if (first_out && n > 0 && m.BufferLength >= 12 + 16 + 4)
            memcpy(first_out, (char *)m.Buffer + 12, 16);
        I_RpcFreeBuffer(&m);
    }
    RpcBindingFree(&h);
    return n;
}

static DWORD run_capture(const WCHAR *cmd, char *out, size_t cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 999;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = wr;
    PROCESS_INFORMATION pi = { 0 };
    WCHAR cl[512];
    wcscpy(cl, cmd);
    BOOL ok = CreateProcessW(NULL, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    size_t pos = 0;
    if (ok) {
        DWORD got = 0;
        while (pos + 1 < cap && ReadFile(rd, out + pos, (DWORD)(cap - 1 - pos), &got, NULL) && got) pos += got;
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD rc = 998;
        GetExitCodeProcess(pi.hProcess, &rc);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CloseHandle(rd);
        out[pos] = 0;
        return rc;
    }
    CloseHandle(rd);
    out[0] = 0;
    return 997;
}

static void test_ts1_ts2(void)
{
    ITaskService *svc = NULL;
    VARIANT none = { 0 };
    BSTR root_path = SysAllocString(L"\\");
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    if (hr == S_OK) hr = ITaskService_Connect(svc, none, none, none, none);
    if (hr == S_OK) hr = ITaskService_GetFolder(svc, root_path, &ts_root);
    SysFreeString(root_path);
    CHECK(hr == S_OK && ts_root, "ITaskService connect hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !ts_root) return;

    /* 1. TS-1: Monthly trigger with indefinite repetition (Interval=PT1H, no Duration) */
    {
        IRegisteredTask *t = ts_reg(L"\\Tp1MonIndef",
            L"<CalendarTrigger><Repetition><Interval>PT1H</Interval></Repetition>"
            L"<StartBoundary>2025-01-01T00:00:00</StartBoundary>"
            L"<ScheduleByMonth><DaysOfMonth><Day>1</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>", TRUE);
        if (t) {
            SYSTEMTIME from = { 2025, 1, 0, 15, 12, 0, 0, 0 }, to = { 2025, 1, 0, 15, 15, 0, 0, 0 };
            SYSTEMTIME *times = NULL; DWORD cnt = 0;
            hr = IRegisteredTask_GetRunTimes(t, &from, &to, &cnt, &times);
            CHECK(hr == S_OK && cnt == 3 && times &&
                  times[0].wYear == 2025 && times[0].wMonth == 1 && times[0].wDay == 15 && times[0].wHour == 13 &&
                  times[2].wDay == 15 && times[2].wHour == 15,
                  "TS-1 monthly indef: hr=%#lx cnt=%lu first=%04u-%02u-%02uT%02u",
                  (unsigned long)hr, cnt, times && cnt ? times[0].wYear : 0, times && cnt ? times[0].wMonth : 0,
                  times && cnt ? times[0].wDay : 0, times && cnt ? times[0].wHour : 0);
            if (times) CoTaskMemFree(times);
            ts_del(t, L"\\Tp1MonIndef");
        }
    }

    /* 2. TS-1: Monthly Feb 29 leap-day across non-leap century 2100 with indefinite repetition */
    {
        IRegisteredTask *t = ts_reg(L"\\Tp1Feb29Indef",
            L"<CalendarTrigger><Repetition><Interval>PT12H</Interval></Repetition>"
            L"<StartBoundary>2096-02-29T00:00:00</StartBoundary>"
            L"<ScheduleByMonth><DaysOfMonth><Day>29</Day></DaysOfMonth><Months><February/></Months></ScheduleByMonth></CalendarTrigger>", TRUE);
        if (t) {
            /* Use February (same DST season as Feb 29 in any timezone), 7 years after 2096 across non-leap 2100 */
            SYSTEMTIME from = { 2103, 2, 0, 15, 0, 0, 0, 0 }, to = { 2103, 2, 0, 16, 0, 0, 0, 0 };
            SYSTEMTIME *times = NULL; DWORD cnt = 0;
            hr = IRegisteredTask_GetRunTimes(t, &from, &to, &cnt, &times);
            CHECK(hr == S_OK && cnt == 2 && times &&
                  times[0].wYear == 2103 && times[0].wMonth == 2 && times[0].wDay == 15 && times[0].wHour == 12 &&
                  times[1].wYear == 2103 && times[1].wMonth == 2 && times[1].wDay == 16 && times[1].wHour == 0,
                  "TS-1 Feb29 indef: hr=%#lx cnt=%lu first=%04u-%02u-%02uT%02u",
                  (unsigned long)hr, cnt, times && cnt ? times[0].wYear : 0, times && cnt ? times[0].wMonth : 0,
                  times && cnt ? times[0].wDay : 0, times && cnt ? times[0].wHour : 0);
            if (times) CoTaskMemFree(times);
            ts_del(t, L"\\Tp1Feb29Indef");
        }
    }

    /* 3. TS-1: MonthlyDOW with indefinite repetition */
    {
        IRegisteredTask *t = ts_reg(L"\\Tp1MdIndef",
            L"<CalendarTrigger><Repetition><Interval>PT2H</Interval></Repetition>"
            L"<StartBoundary>2025-01-01T00:00:00</StartBoundary>"
            L"<ScheduleByMonthDayOfWeek><Weeks><Week>1</Week></Weeks>"
            L"<DaysOfWeek><Monday/></DaysOfWeek><Months><January/></Months></ScheduleByMonthDayOfWeek></CalendarTrigger>", TRUE);
        if (t) {
            SYSTEMTIME from = { 2025, 1, 0, 20, 0, 0, 0, 0 };
            SYSTEMTIME *times = NULL; DWORD cnt = 2;
            hr = IRegisteredTask_GetRunTimes(t, &from, NULL, &cnt, &times);
            CHECK(hr == S_FALSE && cnt == 2 && times &&
                  times[0].wYear == 2025 && times[0].wMonth == 1 && times[0].wDay == 20 && times[0].wHour == 2 &&
                  times[1].wHour == 4,
                  "TS-1 MonthlyDOW indef: hr=%#lx cnt=%lu first=%04u-%02u-%02uT%02u",
                  (unsigned long)hr, cnt, times && cnt ? times[0].wYear : 0, times && cnt ? times[0].wMonth : 0,
                  times && cnt ? times[0].wDay : 0, times && cnt ? times[0].wHour : 0);
            if (times) CoTaskMemFree(times);
            ts_del(t, L"\\Tp1MdIndef");
        }
    }

    /* 4. TS-2: SchRpcScheduledRuntimes RPC parity */
    {
        IRegisteredTask *t = ts_reg(L"\\Tp1RpcDaily",
            L"<CalendarTrigger><StartBoundary>2020-01-01T12:00:00</StartBoundary>"
            L"<Enabled>false</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>", TRUE);
        if (t) {
            SYSTEMTIME first = { 0 };
            /* NULL start -> begins at StartBoundary (2020-01-01T12:00), returns S_FALSE when more follow */
            int n = rpc_scheduled_runtimes(L"\\Tp1RpcDaily", NULL, NULL, 0, 3, &first, &hr);
            CHECK(hr == S_FALSE && n == 3 && first.wYear == 2020 && first.wMonth == 1 && first.wDay == 1 && first.wHour == 12,
                  "TS-2 RPC NULL start + disabled trigger: hr=%#lx n=%d first=%04u-%02u-%02u",
                  (unsigned long)hr, n, first.wYear, first.wMonth, first.wDay);
            /* non-zero flags -> E_INVALIDARG */
            n = rpc_scheduled_runtimes(L"\\Tp1RpcDaily", NULL, NULL, 1, 3, NULL, &hr);
            CHECK(hr == E_INVALIDARG && n == 0, "TS-2 RPC flags=1: hr=%#lx n=%d", (unsigned long)hr, n);
            /* count=0 with NULL end -> 4062 runs, S_FALSE */
            n = rpc_scheduled_runtimes(L"\\Tp1RpcDaily", NULL, NULL, 0, 0, NULL, &hr);
            CHECK(hr == S_FALSE && n == 4062, "TS-2 RPC count=0: hr=%#lx n=%d", (unsigned long)hr, n);
            /* range with no runs -> SCHED_S_TASK_NO_MORE_RUNS (0x41304) */
            SYSTEMTIME e0 = { 2019, 1, 0, 1, 0, 0, 0, 0 };
            n = rpc_scheduled_runtimes(L"\\Tp1RpcDaily", NULL, &e0, 0, 3, NULL, &hr);
            CHECK(hr == 0x00041304 && n == 0, "TS-2 RPC no runs: hr=%#lx n=%d", (unsigned long)hr, n);
            ts_del(t, L"\\Tp1RpcDaily");
        }

        IRegisteredTask *tl = ts_reg(L"\\Tp1RpcLogon", L"<LogonTrigger/>", TRUE);
        if (tl) {
            int n = rpc_scheduled_runtimes(L"\\Tp1RpcLogon", NULL, NULL, 0, 3, NULL, &hr);
            CHECK(hr == 0x00041305 && n == 0, "TS-2 RPC logon-only: hr=%#lx n=%d", (unsigned long)hr, n);
            ts_del(tl, L"\\Tp1RpcLogon");
        }

        IRegisteredTask *t2 = ts_reg(L"\\Tp1RpcDup",
            L"<TimeTrigger><StartBoundary>2030-05-01T12:00:00</StartBoundary></TimeTrigger>"
            L"<TimeTrigger><StartBoundary>2030-05-01T12:00:00</StartBoundary></TimeTrigger>", TRUE);
        if (t2) {
            int n = rpc_scheduled_runtimes(L"\\Tp1RpcDup", NULL, NULL, 0, 10, NULL, &hr);
            CHECK(hr == S_OK && n == 2, "TS-2 RPC simultaneous triggers: hr=%#lx n=%d", (unsigned long)hr, n);
            ts_del(t2, L"\\Tp1RpcDup");
        }
    }

    /* 5. TS-2: schtasks /query for disabled task vs disabled trigger (RUN16 AN) */
    {
        IRegisteredTask *td = ts_reg(L"\\Tp1DisTask",
            L"<CalendarTrigger><StartBoundary>2099-06-01T12:00:00</StartBoundary>"
            L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>", FALSE);
        IRegisteredTask *dt = ts_reg(L"\\Tp1DisTrig",
            L"<CalendarTrigger><StartBoundary>2099-06-01T12:00:00</StartBoundary>"
            L"<Enabled>false</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>", TRUE);
        char out[2048];
        if (td) {
            DWORD rc = run_capture(L"schtasks.exe /Query /TN \\Tp1DisTask", out, sizeof out);
            CHECK(rc == 0 && strstr(out, "N/A") && strstr(out, "Disabled"),
                  "TS-2 schtasks disabled task: rc=%lu out=[%s]", rc, out);
            ts_del(td, L"\\Tp1DisTask");
        }
        if (dt) {
            DWORD rc = run_capture(L"schtasks.exe /Query /TN \\Tp1DisTrig", out, sizeof out);
            CHECK(rc == 0 && strstr(out, "06/01/2099") && strstr(out, "Ready") && !strstr(out, "N/A"),
                  "TS-2 schtasks disabled trigger: rc=%lu out=[%s]", rc, out);
            ts_del(dt, L"\\Tp1DisTrig");
        }
    }

    ITaskFolder_Release(ts_root);
    ITaskService_Release(svc);
}

int main(void)
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc >= 4 && !wcscmp(argv[1], L"svc")) {
        svc_mode = argv[2];
        wcscpy(logdir, argv[3]);
        SERVICE_TABLE_ENTRYW tbl[] = { { (WCHAR *)L"", svc_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(tbl) ? 0 : (int)GetLastError();
    }
    if (argc >= 3 && !wcscmp(argv[1], L"prep")) {
        wcscpy(logdir, argv[2]);
        scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        if (!scm) return 1;
        SC_HANDLE ih = make_svc(L"Tp1IdleTrig", L"run", SERVICE_DEMAND_START, NULL);
        if (ih) CloseServiceHandle(ih);
        CloseServiceHandle(scm);
        return fails != 0;
    }
    if (argc < 2) { printf("FAIL: missing logdir arg\n"); return 2; }
    wcscpy(logdir, argv[1]);
    CloseHandle(CreateThread(NULL, 0, watchdog, (void *)20000, 0, NULL));

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (scm) {
        test_sv1_triggers();
        test_sv9_failure_actions();
        test_lv1_sizes_and_ptrs();
        CloseServiceHandle(scm);
    }
    test_ts1_ts2();
    CoUninitialize();

    if (!fails) printf("TEST_P1_SV1_TS1_1440 OK\n");
    return fails != 0;
}
