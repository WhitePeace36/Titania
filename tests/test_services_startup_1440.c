/*
 * Regression tests for B31-SERVICES-STARTUP:
 *   SCM-6: SERVICE_WIN32_SHARE_PROCESS shared dispatcher (Win11 RUN24 HC 1)
 *   SCM-7: Live registry config reads & Start==4 parity (Win11 RUN24 HB 2)
 *   SCM-8: StartService ServicesPipeTimeout + kill + STOPPED (Win11 RUN25 HT 5)
 *   SCM-3: Stopped service with living process lives mid-session, reaped at session end (Win11 RUN24 HC 4)
 *   SV-3:  NotifyServiceStatusChangeA returns ANSI MULTI_SZ service names
 *   SV-2:  Task Scheduler waits on stop_fd / pidfd instead of 1-2s / 100ms polling
 *   PERF-4: All 7 svchost.exe groups + services.exe + explorer.exe present at startup with low cost
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); fflush(stdout); fails++; } \
} while (0)

static WCHAR self[MAX_PATH];
static SC_HANDLE scm;

static DWORD query_state(SC_HANDLE h, DWORD *pid, DWORD *exit_code)
{
    SERVICE_STATUS_PROCESS sp = {};
    DWORD need = 0;
    if (!QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need)) return 0;
    if (pid) *pid = sp.dwProcessId;
    if (exit_code) *exit_code = sp.dwWin32ExitCode;
    return sp.dwCurrentState;
}

static int wait_state(SC_HANDLE h, DWORD want, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        if (query_state(h, NULL, NULL) == want) return 1;
        if ((int)(GetTickCount() - end) >= 0) return 0;
        Sleep(10);
    }
}

static void delete_svc(const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (!h) return;
    SERVICE_STATUS st;
    ControlService(h, SERVICE_CONTROL_STOP, &st);
    wait_state(h, SERVICE_STOPPED, 3000);
    DeleteService(h);
    CloseServiceHandle(h);
}

/* ---------------- service entry modes ---------------- */
typedef struct {
    WCHAR name[64];
    SERVICE_STATUS_HANDLE sh;
    HANDLE stop_ev;
    DWORD type;
    DWORD initial_state;
    int linger_after_stop;
} svc_slot;

static svc_slot g_slots[4];
static CRITICAL_SECTION g_cs;
static WCHAR g_logdir[MAX_PATH];

static void write_log(const WCHAR *file, const char *text)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\%ls", g_logdir, file);
    FILE *f = _wfopen(p, L"a");
    if (f) { fputs(text, f); fclose(f); }
}

static DWORD WINAPI slot_handler(DWORD code, DWORD ev, void *data, void *ctx)
{
    (void)ev; (void)data;
    svc_slot *sl = (svc_slot *)ctx;
    if (code == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS st = { sl->type, SERVICE_STOP_PENDING, 0, 0, 0, 1, 2000 };
        SetServiceStatus(sl->sh, &st);
        SetEvent(sl->stop_ev);
        return NO_ERROR;
    }
    if (code == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    if (code == 128) { Sleep(700); return NO_ERROR; }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void run_slot(int idx, DWORD argc, WCHAR **argv)
{
    svc_slot *sl = &g_slots[idx];
    sl->stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sl->sh = RegisterServiceCtrlHandlerExW(sl->name, slot_handler, sl);
    char line[256];
    snprintf(line, sizeof line, "pid=%lu argc=%lu arg0=%ls\n",
             (unsigned long)GetCurrentProcessId(), (unsigned long)argc,
             (argc > 0 && argv && argv[0]) ? argv[0] : L"(null)");
    write_log(sl->name, line);
    SERVICE_STATUS st = { sl->type, sl->initial_state, SERVICE_ACCEPT_STOP, 0, 0, 0, 0 };
    SetServiceStatus(sl->sh, &st);
    WaitForSingleObject(sl->stop_ev, 25000);
    st.dwCurrentState = SERVICE_STOPPED;
    st.dwControlsAccepted = 0;
    SetServiceStatus(sl->sh, &st);
    CloseHandle(sl->stop_ev);
}

static void WINAPI svc_main_0(DWORD argc, WCHAR **argv) { run_slot(0, argc, argv); }
static void WINAPI svc_main_1(DWORD argc, WCHAR **argv) { run_slot(1, argc, argv); }
static void WINAPI svc_main_2(DWORD argc, WCHAR **argv) { run_slot(2, argc, argv); }

static int run_service_mode(int argc, WCHAR **argv)
{
    InitializeCriticalSection(&g_cs);
    if (argc < 3) return 1;
    wcscpy(g_logdir, argv[2]);
    if (!wcscmp(argv[1], L"share_svc")) {
        wcscpy(g_slots[0].name, L"TssShare1");
        g_slots[0].type = SERVICE_WIN32_SHARE_PROCESS;
        g_slots[0].initial_state = SERVICE_RUNNING;
        wcscpy(g_slots[1].name, L"TssShare2");
        g_slots[1].type = SERVICE_WIN32_SHARE_PROCESS;
        g_slots[1].initial_state = SERVICE_RUNNING;
        wcscpy(g_slots[2].name, L"TssShareOther");
        g_slots[2].type = SERVICE_WIN32_SHARE_PROCESS;
        g_slots[2].initial_state = SERVICE_RUNNING;
        SERVICE_TABLE_ENTRYW tbl[] = {
            { L"TssShare1", svc_main_0 },
            { L"TssShare2", svc_main_1 },
            { L"TssShareOther", svc_main_2 },
            { NULL, NULL }
        };
        BOOL ok = StartServiceCtrlDispatcherW(tbl);
        char b[64];
        snprintf(b, sizeof b, "disp=%d err=%lu\n", ok ? 1 : 0, (unsigned long)GetLastError());
        write_log(L"share_disp", b);
        return ok ? 0 : 2;
    }
    if (!wcscmp(argv[1], L"own_svc")) {
        wcscpy(g_slots[0].name, L"TssOwn");
        g_slots[0].type = SERVICE_WIN32_OWN_PROCESS;
        g_slots[0].initial_state = (argc >= 4 && !wcscmp(argv[3], L"paused")) ? SERVICE_PAUSED : SERVICE_RUNNING;
        SERVICE_TABLE_ENTRYW tbl[] = { { L"TssOwn", svc_main_0 }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(tbl) ? 0 : 2;
    }
    if (!wcscmp(argv[1], L"hang_svc")) {
        char b[64];
        snprintf(b, sizeof b, "%lu\n", (unsigned long)GetCurrentProcessId());
        write_log(L"hang_pid", b);
        Sleep(30000);
        return 0;
    }
    if (!wcscmp(argv[1], L"linger_svc")) {
        wcscpy(g_slots[0].name, L"TssLinger");
        g_slots[0].type = SERVICE_WIN32_OWN_PROCESS;
        g_slots[0].initial_state = SERVICE_RUNNING;
        SERVICE_TABLE_ENTRYW tbl[] = { { L"TssLinger", svc_main_0 }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(tbl);
        /* Report STOPPED and keep living past dispatcher return (Win11 RUN24 HC 4 / SCM-3) */
        char b[64];
        snprintf(b, sizeof b, "%lu\n", (unsigned long)GetCurrentProcessId());
        write_log(L"linger_pid", b);
        Sleep(30000);
        return 0;
    }
    if (!wcscmp(argv[1], L"sleep_task")) {
        write_log(L"task_started", "1\n");
        Sleep(700);
        write_log(L"task_done", "1\n");
        return 0;
    }
    return 1;
}

/* Helper thread for SCM-6 wedged-dispatcher timeout check */
static DWORD WINAPI send_wedge_ctrl(void *arg)
{
    SERVICE_STATUS st = {};
    ControlService((SC_HANDLE)arg, 128, &st);
    return 0;
}

/* ---------------- SCM-6: SERVICE_WIN32_SHARE_PROCESS ---------------- */
static void test_scm6_share(const WCHAR *logdir)
{
    WCHAR cmd[2 * MAX_PATH], cmd_extra[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" share_svc \"%ls\"", self, logdir);
    swprintf(cmd_extra, 2 * MAX_PATH, L"\"%ls\" share_svc \"%ls\" extra", self, logdir);

    delete_svc(L"TssShare1");
    delete_svc(L"TssShare2");
    delete_svc(L"TssShareMissing");
    delete_svc(L"TssShareOther");
    delete_svc(L"TssOwnSame");

    SC_HANDLE h1 = CreateServiceW(scm, L"TssShare1", L"TssShare1", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  cmd, NULL, NULL, NULL, NULL, NULL);
    SC_HANDLE h2 = CreateServiceW(scm, L"TssShare2", L"TssShare2", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  cmd, NULL, NULL, NULL, NULL, NULL);
    SC_HANDLE hm = CreateServiceW(scm, L"TssShareMissing", L"TssShareMissing", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  cmd, NULL, NULL, NULL, NULL, NULL);
    SC_HANDLE ho = CreateServiceW(scm, L"TssShareOther", L"TssShareOther", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  cmd_extra, NULL, NULL, NULL, NULL, NULL);
    SC_HANDLE hu = CreateServiceW(scm, L"TssOwnSame", L"TssOwnSame", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                  cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(h1 && h2 && hm && ho && hu, "SCM-6 CreateService failed (%lu)", GetLastError());
    if (!h1 || !h2 || !hm || !ho || !hu) goto out;

    CHECK(StartServiceW(h1, 0, NULL), "SCM-6 StartService(TssShare1) err=%lu", GetLastError());
    CHECK(wait_state(h1, SERVICE_RUNNING, 3000), "SCM-6 TssShare1 RUNNING");
    DWORD pid1 = 0, pid2 = 0, pidm = 0, pido = 0, pidu = 0;
    query_state(h1, &pid1, NULL);
    CHECK(pid1 != 0, "SCM-6 pid1 nonzero");

    CHECK(StartServiceW(h2, 0, NULL), "SCM-6 StartService(TssShare2) err=%lu", GetLastError());
    CHECK(wait_state(h2, SERVICE_RUNNING, 3000), "SCM-6 TssShare2 RUNNING");
    query_state(h2, &pid2, NULL);
    CHECK(pid2 == pid1, "SCM-6 SHARE_PROCESS same ImagePath must share ONE process (pid1=%lu pid2=%lu)",
          (unsigned long)pid1, (unsigned long)pid2);

    /* Name not in dispatcher's table -> 0 / ERROR_SERVICE_NOT_IN_EXE (1083), state stays STOPPED */
    SetLastError(0);
    BOOL ok_m = StartServiceW(hm, 0, NULL);
    DWORD err_m = GetLastError();
    DWORD st_m = query_state(hm, &pidm, NULL);
    CHECK(!ok_m && err_m == ERROR_SERVICE_NOT_IN_EXE && st_m == SERVICE_STOPPED && pidm == 0,
          "SCM-6 missing name: ok=%d err=%lu state=%lu pid=%lu (want 0/1083/1/0)",
          ok_m, (unsigned long)err_m, (unsigned long)st_m, (unsigned long)pidm);

    /* Different args -> separate process */
    CHECK(StartServiceW(ho, 0, NULL) && wait_state(ho, SERVICE_RUNNING, 3000),
          "SCM-6 StartService(TssShareOther) err=%lu", GetLastError());
    query_state(ho, &pido, NULL);
    CHECK(pido != 0 && pido != pid1, "SCM-6 different args must spawn separate process (pid1=%lu pido=%lu)",
          (unsigned long)pid1, (unsigned long)pido);

    /* OWN_PROCESS with same ImagePath -> separate process */
    CHECK(StartServiceW(hu, 0, NULL) && wait_state(hu, SERVICE_RUNNING, 3000),
          "SCM-6 StartService(TssOwnSame) err=%lu", GetLastError());
    query_state(hu, &pidu, NULL);
    CHECK(pidu != 0 && pidu != pid1, "SCM-6 OWN_PROCESS must spawn separate process (pid1=%lu pidu=%lu)",
          (unsigned long)pid1, (unsigned long)pidu);

    /* Stopping TssShare2 while TssShare1 runs, then wedging dispatcher on custom control 128:
     * StartService(TssShare2) must time out with 1053 and NOT spawn a duplicate process! */
    SERVICE_STATUS st = {};
    CHECK(ControlService(h2, SERVICE_CONTROL_STOP, &st), "SCM-6 stop TssShare2 (pre-wedge) err=%lu", GetLastError());
    CHECK(wait_state(h2, SERVICE_STOPPED, 3000), "SCM-6 TssShare2 STOPPED (pre-wedge)");
    {
        HKEY ck = NULL;
        DWORD old_to = 0, old_sz = sizeof old_to, old_ty = 0, had_to = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", 0, KEY_READ | KEY_WRITE, &ck) == 0) {
            had_to = (RegQueryValueExW(ck, L"ServicesPipeTimeout", NULL, &old_ty, (BYTE *)&old_to, &old_sz) == 0);
            DWORD to = 300;
            RegSetValueExW(ck, L"ServicesPipeTimeout", 0, REG_DWORD, (const BYTE *)&to, sizeof to);
            HANDLE wt = CreateThread(NULL, 0, send_wedge_ctrl, h1, 0, NULL);
            Sleep(80);
            SetLastError(0);
            BOOL ok_w = StartServiceW(h2, 0, NULL);
            DWORD err_w = GetLastError(), pid_w = 0;
            DWORD st_w = query_state(h2, &pid_w, NULL);
            CHECK(!ok_w && err_w == ERROR_SERVICE_REQUEST_TIMEOUT && st_w == SERVICE_STOPPED && pid_w == 0,
                  "SCM-6 wedged share host: ok=%d err=%lu state=%lu pid=%lu (want 0/1053/1/0, no dup proc)",
                  ok_w, (unsigned long)err_w, (unsigned long)st_w, (unsigned long)pid_w);
            if (wt) { WaitForSingleObject(wt, 3000); CloseHandle(wt); }
            if (had_to) RegSetValueExW(ck, L"ServicesPipeTimeout", 0, old_ty, (const BYTE *)&old_to, old_sz);
            else RegDeleteValueW(ck, L"ServicesPipeTimeout");
            RegCloseKey(ck);
        }
        /* After dispatcher unblocks, TssShare2 must still join pid1 cleanly */
        CHECK(StartServiceW(h2, 0, NULL) && wait_state(h2, SERVICE_RUNNING, 3000), "SCM-6 restart TssShare2 after wedge");
        DWORD pid2_re = 0;
        query_state(h2, &pid2_re, NULL);
        CHECK(pid2_re == pid1, "SCM-6 restart after wedge must still share pid1 (pid1=%lu pid2=%lu)",
              (unsigned long)pid1, (unsigned long)pid2_re);
    }

    /* Stopping TssShare1 must leave TssShare2 RUNNING in pid1 */
    CHECK(ControlService(h1, SERVICE_CONTROL_STOP, &st), "SCM-6 stop TssShare1 err=%lu", GetLastError());
    CHECK(wait_state(h1, SERVICE_STOPPED, 3000), "SCM-6 TssShare1 STOPPED");
    DWORD pid2_after = 0;
    CHECK(query_state(h2, &pid2_after, NULL) == SERVICE_RUNNING && pid2_after == pid1,
          "SCM-6 TssShare2 must remain RUNNING after TssShare1 stops (pid=%lu)", (unsigned long)pid2_after);

    /* Stopping TssShare2 finishes the shared process cleanly */
    CHECK(ControlService(h2, SERVICE_CONTROL_STOP, &st), "SCM-6 stop TssShare2 err=%lu", GetLastError());
    CHECK(wait_state(h2, SERVICE_STOPPED, 3000), "SCM-6 TssShare2 STOPPED");

    ControlService(ho, SERVICE_CONTROL_STOP, &st);
    wait_state(ho, SERVICE_STOPPED, 3000);
    ControlService(hu, SERVICE_CONTROL_STOP, &st);
    wait_state(hu, SERVICE_STOPPED, 3000);

out:
    if (h1) { DeleteService(h1); CloseServiceHandle(h1); }
    if (h2) { DeleteService(h2); CloseServiceHandle(h2); }
    if (hm) { DeleteService(hm); CloseServiceHandle(hm); }
    if (ho) { DeleteService(ho); CloseServiceHandle(ho); }
    if (hu) { DeleteService(hu); CloseServiceHandle(hu); }
}

/* ---------------- SCM-7: Registry writes take effect immediately ---------------- */
static void test_scm7_reg(const WCHAR *logdir)
{
    WCHAR cmd_old[2 * MAX_PATH], cmd_new[2 * MAX_PATH];
    swprintf(cmd_old, 2 * MAX_PATH, L"\"%ls\" own_svc \"%ls\" run", self, logdir);
    swprintf(cmd_new, 2 * MAX_PATH, L"\"%ls\" own_svc \"%ls\" paused", self, logdir);

    delete_svc(L"TssReg");
    SC_HANDLE h = CreateServiceW(scm, L"TssReg", L"TssRegDisp", SERVICE_ALL_ACCESS,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
                                 cmd_old, NULL, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "SCM-7 CreateService failed (%lu)", GetLastError());
    if (!h) return;

    HKEY hk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TssReg", 0, KEY_ALL_ACCESS, &hk) == 0,
          "SCM-7 open service key");
    if (!hk) { DeleteService(h); CloseServiceHandle(h); return; }

    /* Write ImagePath, Start=4, Type=0x20, ErrorControl=2, ObjectName, DisplayName directly to registry */
    DWORD dw_start = SERVICE_DISABLED, dw_type = SERVICE_WIN32_SHARE_PROCESS, dw_err = SERVICE_ERROR_SEVERE;
    const WCHAR *acct = L"NT AUTHORITY\\LocalService";
    const WCHAR *new_disp = L"RegChangedDisp";
    RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)cmd_new, (DWORD)((wcslen(cmd_new) + 1) * 2));
    RegSetValueExW(hk, L"Start", 0, REG_DWORD, (const BYTE *)&dw_start, 4);
    RegSetValueExW(hk, L"Type", 0, REG_DWORD, (const BYTE *)&dw_type, 4);
    RegSetValueExW(hk, L"ErrorControl", 0, REG_DWORD, (const BYTE *)&dw_err, 4);
    RegSetValueExW(hk, L"ObjectName", 0, REG_SZ, (const BYTE *)acct, (DWORD)((wcslen(acct) + 1) * 2));
    RegSetValueExW(hk, L"DisplayName", 0, REG_SZ, (const BYTE *)new_disp, (DWORD)((wcslen(new_disp) + 1) * 2));

    BYTE buf[4096];
    DWORD need = 0;
    QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)buf;
    CHECK(QueryServiceConfigW(h, qc, sizeof buf, &need), "SCM-7 QueryServiceConfigW on open handle err=%lu", GetLastError());
    CHECK(!_wcsicmp(qc->lpBinaryPathName, cmd_new), "SCM-7 ImagePath='%ls' want '%ls'", qc->lpBinaryPathName, cmd_new);
    CHECK(qc->dwStartType == SERVICE_DISABLED, "SCM-7 Start=%lu want 4", (unsigned long)qc->dwStartType);
    CHECK(qc->dwServiceType == SERVICE_WIN32_SHARE_PROCESS, "SCM-7 Type=%#lx want 0x20", (unsigned long)qc->dwServiceType);
    CHECK(qc->dwErrorControl == SERVICE_ERROR_SEVERE, "SCM-7 ErrorControl=%lu want 2", (unsigned long)qc->dwErrorControl);
    CHECK(!_wcsicmp(qc->lpServiceStartName, acct), "SCM-7 ObjectName='%ls'", qc->lpServiceStartName);
    /* DisplayName written directly to registry does NOT change SCM's display name (Win11 q1440.reg.DisplayName) */
    CHECK(!wcscmp(qc->lpDisplayName, L"TssRegDisp"), "SCM-7 DisplayName='%ls' want 'TssRegDisp'", qc->lpDisplayName);

    /* Restore Type=0x10 so own_svc matches, keep Start=4 in registry: StartService MUST STILL START (Win11 q1440.reg.Start_4) and run cmd_new (PAUSED)! */
    dw_type = SERVICE_WIN32_OWN_PROCESS;
    RegSetValueExW(hk, L"Type", 0, REG_DWORD, (const BYTE *)&dw_type, 4);
    CHECK(StartServiceW(h, 0, NULL), "SCM-7 StartService with registry Start=4 must still start (err=%lu)", GetLastError());
    CHECK(wait_state(h, SERVICE_PAUSED, 3000), "SCM-7 StartService must run NEW ImagePath (PAUSED state)");
    SERVICE_STATUS st = {};
    ControlService(h, SERVICE_CONTROL_STOP, &st);
    wait_state(h, SERVICE_STOPPED, 3000);

    /* ChangeServiceConfig(NO_CHANGE) must preserve registry Start=4 and new ImagePath (q1440.reg.Start_4.then_ChangeServiceConfig(nothing)) */
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
          "SCM-7 ChangeServiceConfig(nothing)");
    CHECK(QueryServiceConfigW(h, qc, sizeof buf, &need) && qc->dwStartType == SERVICE_DISABLED && !_wcsicmp(qc->lpBinaryPathName, cmd_new),
          "SCM-7 ChangeServiceConfig(nothing) must preserve reg Start=4 & ImagePath");

    /* ChangeServiceConfig(DISABLED) preserves new ImagePath and actually disables StartService (1058) */
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
          "SCM-7 ChangeServiceConfig(DISABLED)");
    CHECK(QueryServiceConfigW(h, qc, sizeof buf, &need) && qc->dwStartType == SERVICE_DISABLED && !_wcsicmp(qc->lpBinaryPathName, cmd_new),
          "SCM-7 ChangeServiceConfig(DISABLED) must preserve reg ImagePath");
    SetLastError(0);
    CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_SERVICE_DISABLED,
          "SCM-7 ChangeServiceConfig(DISABLED) must block StartService with 1058 (err=%lu)", GetLastError());
    CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
          "SCM-7 re-enable");

    /* ImagePath deleted -> QueryServiceConfig returns empty path, StartService fails 0/3 (ERROR_PATH_NOT_FOUND) */
    RegDeleteValueW(hk, L"ImagePath");
    CHECK(QueryServiceConfigW(h, qc, sizeof buf, &need) && qc->lpBinaryPathName[0] == 0,
          "SCM-7 deleted ImagePath: config path='%ls' want empty", qc->lpBinaryPathName);
    SetLastError(0);
    CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND && query_state(h, NULL, NULL) == SERVICE_STOPPED,
          "SCM-7 deleted ImagePath: StartService err=%lu (want 3)", GetLastError());

    /* Whole registry key deleted -> OpenService & GetServiceDisplayName still work, QueryServiceConfig & StartService fail 0/2 */
    RegCloseKey(hk);
    CHECK(RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TssReg") == 0, "SCM-7 delete key");
    SC_HANDLE h2 = OpenServiceW(scm, L"TssReg", SERVICE_QUERY_CONFIG | SERVICE_START);
    CHECK(h2 != NULL, "SCM-7 OpenService after key deleted");
    WCHAR dn[64] = L"";
    DWORD dlen = 64;
    CHECK(GetServiceDisplayNameW(scm, L"TssReg", dn, &dlen) && !wcscmp(dn, L"TssRegDisp"),
          "SCM-7 GetServiceDisplayName after key deleted: '%ls'", dn);
    SetLastError(0);
    CHECK(!QueryServiceConfigW(h, qc, sizeof buf, &need) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SCM-7 QueryServiceConfig after key deleted: err=%lu (want 2)", GetLastError());
    SetLastError(0);
    CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND && query_state(h, NULL, NULL) == SERVICE_STOPPED,
          "SCM-7 StartService after key deleted: err=%lu (want 2)", GetLastError());
    if (h2) CloseServiceHandle(h2);

    DeleteService(h);
    CloseServiceHandle(h);
}

/* ---------------- SCM-8: ServicesPipeTimeout + kill + STOPPED ---------------- */
static void test_scm8_timeout(const WCHAR *logdir)
{
    HKEY ck = NULL;
    DWORD had_old = 0, old_val = 0, old_type = 0, old_cb = 4;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", 0, KEY_ALL_ACCESS, &ck) == 0,
          "SCM-8 open Control key");
    if (!ck) return;
    if (RegQueryValueExW(ck, L"ServicesPipeTimeout", NULL, &old_type, (BYTE *)&old_val, &old_cb) == 0) had_old = 1;
    DWORD timeout_ms = 600;
    CHECK(RegSetValueExW(ck, L"ServicesPipeTimeout", 0, REG_DWORD, (const BYTE *)&timeout_ms, 4) == 0,
          "SCM-8 set ServicesPipeTimeout");

    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" hang_svc \"%ls\"", self, logdir);
    delete_svc(L"TssHang");
    SC_HANDLE h = CreateServiceW(scm, L"TssHang", L"TssHang", SERVICE_ALL_ACCESS,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "SCM-8 CreateService err=%lu", GetLastError());
    if (h) {
        for (int round = 0; round < 2; round++) {
            DWORD t0 = GetTickCount();
            SetLastError(0);
            BOOL ok = StartServiceW(h, 0, NULL);
            DWORD err = GetLastError();
            DWORD elapsed = GetTickCount() - t0;
            CHECK(!ok && err == ERROR_SERVICE_REQUEST_TIMEOUT,
                  "SCM-8 round %d: ok=%d err=%lu (want 0/1053)", round, ok, (unsigned long)err);
            CHECK(elapsed < 4000, "SCM-8 round %d: ServicesPipeTimeout=600ms took %lu ms", round, (unsigned long)elapsed);
            DWORD pid = 99, ec = 99;
            DWORD st = query_state(h, &pid, &ec);
            CHECK(st == SERVICE_STOPPED && pid == 0 && ec == 0,
                  "SCM-8 round %d: after timeout state=%lu pid=%lu exit=%lu (want 1/0/0)",
                  round, (unsigned long)st, (unsigned long)pid, (unsigned long)ec);
            SERVICE_STATUS cst = {};
            SetLastError(0);
            BOOL cok = ControlService(h, SERVICE_CONTROL_STOP, &cst);
            DWORD cerr = GetLastError();
            CHECK(!cok && cerr == ERROR_SERVICE_NOT_ACTIVE,
                  "SCM-8 round %d: ControlService(STOP) ok=%d err=%lu (want 0/1062)", round, cok, (unsigned long)cerr);
        }
        /* Verify the spawned hang_svc processes are gone */
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\hang_pid", logdir);
        FILE *f = _wfopen(p, L"r");
        int seen = 0;
        if (f) {
            unsigned long cpid = 0;
            while (fscanf(f, "%lu", &cpid) == 1) {
                seen++;
                HANDLE ph = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)cpid);
                if (ph) {
                    DWORD w = WaitForSingleObject(ph, 1000);
                    CHECK(w == WAIT_OBJECT_0, "SCM-8 timed-out service pid %lu still alive (w=%lu)", cpid, (unsigned long)w);
                    CloseHandle(ph);
                }
            }
            fclose(f);
        }
        CHECK(seen >= 2, "SCM-8 expected 2 timed-out starts, saw %d", seen);
        DeleteService(h);
        CloseServiceHandle(h);
    }

    if (had_old) RegSetValueExW(ck, L"ServicesPipeTimeout", 0, old_type, (const BYTE *)&old_val, 4);
    else RegDeleteValueW(ck, L"ServicesPipeTimeout");
    RegCloseKey(ck);
}

/* ---------------- SV-3: NotifyServiceStatusChangeA ---------------- */
static int g_notify_calls;
static DWORD g_notify_trig;
static char g_notify_names[256];
static size_t g_notify_bytes;

static void CALLBACK notify_a_cb(PVOID param)
{
    SERVICE_NOTIFYA *sn = (SERVICE_NOTIFYA *)param;
    g_notify_calls++;
    g_notify_trig = sn->dwNotificationTriggered;
    g_notify_bytes = 0;
    memset(g_notify_names, 0, sizeof g_notify_names);
    if (sn->pszServiceNames) {
        /* Copy double-NUL-terminated ANSI MULTI_SZ (or up to 16 bytes if broken wide) */
        const char *p = sn->pszServiceNames;
        size_t i = 0;
        while (i + 2 < sizeof g_notify_names) {
            g_notify_names[i] = p[i];
            if (p[i] == '\0' && p[i + 1] == '\0') { g_notify_names[i + 1] = '\0'; i += 2; break; }
            i++;
        }
        g_notify_bytes = i;
        LocalFree(sn->pszServiceNames);
        sn->pszServiceNames = NULL;
    }
}

static void test_sv3_notify_a(void)
{
    HMODULE sh = LoadLibraryA("sechost.dll");
    typedef DWORD (WINAPI *notify_a_t)(SC_HANDLE, DWORD, PSERVICE_NOTIFYA);
    notify_a_t fn = sh ? (notify_a_t)(void *)GetProcAddress(sh, "NotifyServiceStatusChangeA") : NULL;
    CHECK(fn != NULL, "SV-3 GetProcAddress(sechost!NotifyServiceStatusChangeA)");
    if (!fn) return;

    delete_svc(L"TssNotifyA1");
    SERVICE_NOTIFYA sn = {};
    sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    sn.pfnNotifyCallback = notify_a_cb;

    /* First call establishes baseline, second watches CREATED */
    g_notify_calls = 0;
    DWORD rc = fn(scm, SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED, &sn);
    CHECK(rc == ERROR_SUCCESS, "SV-3 NotifyServiceStatusChangeA register rc=%lu", (unsigned long)rc);

    SC_HANDLE h = CreateServiceW(scm, L"TssNotifyA1", L"TssNotifyA1", SERVICE_ALL_ACCESS,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 L"C:\\windows\\system32\\cmd.exe", NULL, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "SV-3 CreateService err=%lu", GetLastError());
    for (int i = 0; i < 40 && !g_notify_calls; i++) SleepEx(50, TRUE);
    CHECK(g_notify_calls == 1 && (g_notify_trig & SERVICE_NOTIFY_CREATED),
          "SV-3 CREATED callback calls=%d trig=%#lx", g_notify_calls, (unsigned long)g_notify_trig);
    /* Must be ANSI "/TssNotifyA1\0\0" (NOT wide L"/TssNotifyA1" where byte 1 is '\0'!) */
    CHECK(strcmp(g_notify_names, "/TssNotifyA1") == 0,
          "SV-3 CREATED pszServiceNames='%s' (bytes=%zu b0=%02x b1=%02x) want ANSI '/TssNotifyA1'",
          g_notify_names, g_notify_bytes, (unsigned char)g_notify_names[0], (unsigned char)g_notify_names[1]);

    /* Now watch DELETED */
    g_notify_calls = 0;
    memset(&sn, 0, sizeof sn);
    sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    sn.pfnNotifyCallback = notify_a_cb;
    rc = fn(scm, SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED, &sn);
    CHECK(rc == ERROR_SUCCESS, "SV-3 re-register rc=%lu", (unsigned long)rc);
    if (h) { DeleteService(h); CloseServiceHandle(h); }
    for (int i = 0; i < 40 && !g_notify_calls; i++) SleepEx(50, TRUE);
    CHECK(g_notify_calls == 1 && (g_notify_trig & SERVICE_NOTIFY_DELETED),
          "SV-3 DELETED callback calls=%d trig=%#lx", g_notify_calls, (unsigned long)g_notify_trig);
    CHECK(strcmp(g_notify_names, "TssNotifyA1") == 0,
          "SV-3 DELETED pszServiceNames='%s' want ANSI 'TssNotifyA1'", g_notify_names);
}

/* ---------------- SV-2: Task Scheduler waits on pidfd (no 100ms / 1s polling while task runs) ---------------- */
static unsigned long win_to_linux_pid(DWORD win_pid)
{
    /* src/util/win_id.h: tt_win_id(id) = 4 * id + 4 */
    return win_pid > 4 ? (unsigned long)((win_pid - 4) / 4) : 0ul;
}

static unsigned long long proc_vol_switches(DWORD win_pid)
{
    char pat[80], path[128], line[256];
    unsigned long lpid = win_to_linux_pid(win_pid);
    if (!lpid) return 0;
    snprintf(pat, sizeof pat, "Z:\\proc\\%lu\\task\\*", lpid);
    WIN32_FIND_DATAA fd;
    HANDLE ff = FindFirstFileA(pat, &fd);
    if (ff == INVALID_HANDLE_VALUE) return 0;
    unsigned long long total = 0;
    do {
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        snprintf(path, sizeof path, "Z:\\proc\\%lu\\task\\%s\\status", lpid, fd.cFileName);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        while (fgets(line, sizeof line, f)) {
            if (!strncmp(line, "voluntary_ctxt_switches:", 24)) { total += strtoull(line + 24, NULL, 10); break; }
        }
        fclose(f);
    } while (FindNextFileA(ff, &fd));
    FindClose(ff);
    return total;
}

static void test_sv2_sched(const WCHAR *logdir)
{
    WCHAR cmd[2 * MAX_PATH], xml_path[MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    /* Use P106751991D (> INT64_MAX/1000 s) to also verify in->limit * 1000 does not overflow into busy-spin. */
    swprintf(xml_path, MAX_PATH, L"%ls\\sv2_task.xml", logdir);
    {
        FILE *xf = _wfopen(xml_path, L"wb");
        CHECK(xf != NULL, "SV-2 write task xml");
        if (xf) {
            fprintf(xf,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
                "  <Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>\n"
                "  <Settings><ExecutionTimeLimit>P106751991D</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\n"
                "  <Actions><Exec><Command>%ls</Command><Arguments>sleep_task \"%ls\"</Arguments></Exec></Actions>\n"
                "</Task>\n", self, logdir);
            fclose(xf);
        }
    }
    swprintf(cmd, 2 * MAX_PATH, L"schtasks.exe /create /f /tn TssSv2Sleep /xml \"%ls\"", xml_path);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "SV-2 schtasks /create");
    if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }

    swprintf(cmd, 2 * MAX_PATH, L"schtasks.exe /run /tn TssSv2Sleep");
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "SV-2 schtasks /run");
    if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }

    /* Wait until sleep_task has actually started */
    WCHAR start_path[MAX_PATH], done_path[MAX_PATH];
    swprintf(start_path, MAX_PATH, L"%ls\\task_started", logdir);
    swprintf(done_path, MAX_PATH, L"%ls\\task_done", logdir);
    int saw_start = 0;
    for (int i = 0; i < 150; i++) {
        if (GetFileAttributesW(start_path) != INVALID_FILE_ATTRIBUTES) { saw_start = 1; break; }
        Sleep(10);
    }
    CHECK(saw_start, "SV-2 sleep_task did not start");

    /* Find Schedule service's PID and count its voluntary context switches over 550 ms while task sleeps */
    SC_HANDLE sh = OpenServiceW(scm, L"Schedule", SERVICE_QUERY_STATUS);
    DWORD sched_pid = 0;
    CHECK(sh && query_state(sh, &sched_pid, NULL) == SERVICE_RUNNING && sched_pid != 0,
          "SV-2 Schedule running pid=%lu", (unsigned long)sched_pid);
    if (sh) CloseServiceHandle(sh);

    if (sched_pid) {
        Sleep(40);
        unsigned long long s0 = proc_vol_switches(sched_pid);
        Sleep(550);
        unsigned long long s1 = proc_vol_switches(sched_pid);
        unsigned long long delta = (s1 >= s0) ? (s1 - s0) : 0;
        /* Golden polls every 100 ms (5-8+ wakeups in 550 ms); pidfd wait sleeps without polling (<= 2 wakeups). */
        CHECK(delta <= 2, "SV-2 Schedule woke %llu times in 550 ms while task ran (want <= 2; polling loop!)", delta);
    }

    int saw_done = 0;
    for (int i = 0; i < 100; i++) {
        if (GetFileAttributesW(done_path) != INVALID_FILE_ATTRIBUTES) { saw_done = 1; break; }
        Sleep(15);
    }
    CHECK(saw_done, "SV-2 sleep_task did not finish");
}

/* ---------------- PERF-4: Service hosts present with correct parent/session/PEB ---------------- */
typedef LONG (NTAPI *pNtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef struct {
    PVOID Reserved1;
    PVOID PebBaseAddress;
    PVOID Reserved2[2];
    ULONG_PTR UniqueProcessId;
    PVOID Reserved3;
} PBI_BASIC;

static void test_perf4_hosts(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "PERF-4 snapshot");
    if (snap == INVALID_HANDLE_VALUE) return;
    DWORD svc_pid = 0, exp_pid = 0;
    int svchosts = 0, bad_parent = 0, checked_peb = 0;
    pNtQueryInformationProcess qip = (pNtQueryInformationProcess)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    PROCESSENTRY32W pe = { sizeof pe };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (!_wcsicmp(pe.szExeFile, L"services.exe")) svc_pid = pe.th32ProcessID;
        if (!_wcsicmp(pe.szExeFile, L"explorer.exe")) exp_pid = pe.th32ProcessID;
    }
    CHECK(svc_pid != 0 && exp_pid != 0, "PERF-4 services.exe=%lu explorer.exe=%lu",
          (unsigned long)svc_pid, (unsigned long)exp_pid);
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (!_wcsicmp(pe.szExeFile, L"svchost.exe")) {
            svchosts++;
            if (pe.th32ParentProcessID != svc_pid) bad_parent++;
            DWORD sess = 99;
            CHECK(ProcessIdToSessionId(pe.th32ProcessID, &sess) && sess == 0,
                  "PERF-4 svchost %lu session %lu", (unsigned long)pe.th32ProcessID, (unsigned long)sess);
#ifdef _WIN64
            if (qip && !checked_peb) {
                HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                if (hp) {
                    PBI_BASIC pbi = {};
                    ULONG retl = 0;
                    LONG st = qip(hp, 0, &pbi, sizeof pbi, &retl);
                    BYTE buf[16] = {};
                    SIZE_T got = 0;
                    CHECK(st == 0 && pbi.PebBaseAddress != NULL && ReadProcessMemory(hp, pbi.PebBaseAddress, buf, sizeof buf, &got) && got == sizeof buf,
                          "PERF-4 light svchost %lu PBI st=%#lx peb=%p rpm=%zu",
                          (unsigned long)pe.th32ProcessID, (unsigned long)st, pbi.PebBaseAddress, (size_t)got);
                    CloseHandle(hp);
                    checked_peb = 1;
                }
            }
#else
            checked_peb = 1;
#endif
        }
    }
    CloseHandle(snap);
    CHECK(svchosts >= 7 && bad_parent == 0 && checked_peb == 1,
          "PERF-4 svchosts=%d bad_parent=%d checked_peb=%d", svchosts, bad_parent, checked_peb);
}

/* ---------------- SCM-3: Stopped service whose process lives on ---------------- */
static void test_scm3_linger(const WCHAR *logdir)
{
    WCHAR cmd[2 * MAX_PATH];
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" linger_svc \"%ls\"", self, logdir);
    delete_svc(L"TssLinger");
    SC_HANDLE h = CreateServiceW(scm, L"TssLinger", L"TssLinger", SERVICE_ALL_ACCESS,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "SCM-3 CreateService err=%lu", GetLastError());
    if (!h) return;

    DWORD pid1 = 0, pid2 = 0;
    CHECK(StartServiceW(h, 0, NULL) && wait_state(h, SERVICE_RUNNING, 3000), "SCM-3 first start");
    query_state(h, &pid1, NULL);
    SERVICE_STATUS st = {};
    CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st) && wait_state(h, SERVICE_STOPPED, 3000), "SCM-3 first stop");

    /* Win11 RUN24 HC 4: process stays alive mid-session, next StartService spawns another process */
    HANDLE p1 = OpenProcess(SYNCHRONIZE, FALSE, pid1);
    CHECK(p1 && WaitForSingleObject(p1, 100) == WAIT_TIMEOUT, "SCM-3 process must still live mid-session");
    if (p1) CloseHandle(p1);

    CHECK(StartServiceW(h, 0, NULL) && wait_state(h, SERVICE_RUNNING, 3000), "SCM-3 second start");
    query_state(h, &pid2, NULL);
    CHECK(pid2 != 0 && pid2 != pid1, "SCM-3 second start must spawn new process (pid1=%lu pid2=%lu)",
          (unsigned long)pid1, (unsigned long)pid2);
    CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st) && wait_state(h, SERVICE_STOPPED, 3000), "SCM-3 second stop");

    /* Write both Linux PIDs (tt_win_id(id) = 4*id + 4) for the shell wrapper to verify reaping after session ends */
    char b[128];
    snprintf(b, sizeof b, "%lu\n%lu\n", win_to_linux_pid(pid1), win_to_linux_pid(pid2));
    write_log(L"scm3_linux_pids", b);

    DeleteService(h);
    CloseServiceHandle(h);

    /* PERF-4 DelayedAutoStart setup: leave one DelayedAutoStart-only service for the next session check */
    delete_svc(L"TssDelayedOnly");
    SC_HANDLE hd = CreateServiceW(scm, L"TssDelayedOnly", L"TssDelayedOnly", SERVICE_ALL_ACCESS,
                                  SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                  cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(hd != NULL, "PERF-4 DelayedAutoStart CreateService err=%lu", GetLastError());
    if (hd) {
        SERVICE_DELAYED_AUTO_START_INFO di = { TRUE };
        CHECK(ChangeServiceConfig2W(hd, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &di),
              "PERF-4 ChangeServiceConfig2 DelayedAutoStart err=%lu", GetLastError());
        CloseServiceHandle(hd);
    }
}

static void test_perf4_delayed_check(void)
{
    /* Winmgmt lives in the netsvcs group: with a DelayedAutoStart-only service installed, netsvcs must
     * run full svchost.exe (TITANIA_SERVICE=netsvcs in /proc/<pid>/environ), not the passive light host. */
    SC_HANDLE hs = OpenServiceW(scm, L"Winmgmt", SERVICE_QUERY_STATUS);
    DWORD pid = 0;
    CHECK(hs && query_state(hs, &pid, NULL) == SERVICE_RUNNING && pid != 0,
          "PERF-4 delayed_check Winmgmt pid=%lu", (unsigned long)pid);
    if (hs) CloseServiceHandle(hs);
    int found_env = 0;
    if (pid) {
        char path[80];
        snprintf(path, sizeof path, "Z:\\proc\\%lu\\environ", win_to_linux_pid(pid));
        FILE *f = fopen(path, "rb");
        if (f) {
            size_t cap = 8192, n = 0, r;
            char *buf = (char *)malloc(cap);
            while (buf && (r = fread(buf + n, 1, cap - 1 - n, f)) > 0) {
                n += r;
                if (n >= cap - 1) {
                    size_t ncap = cap <= 0x40000000u ? cap * 2 : 0;
                    char *nb = ncap ? (char *)realloc(buf, ncap) : NULL;
                    if (!nb) break;
                    buf = nb; cap = ncap;
                }
            }
            fclose(f);
            if (buf) {
                buf[n] = '\0';
                for (size_t i = 0; i < n; ) {
                    size_t len = strlen(buf + i);
                    if (!strcmp(buf + i, "TITANIA_SERVICE=netsvcs")) { found_env = 1; break; }
                    i += len + 1;
                }
                free(buf);
            }
        }
    }
    CHECK(found_env, "PERF-4 DelayedAutoStart-only prefix must run full netsvcs svchost (win_pid=%lu)", (unsigned long)pid);
    delete_svc(L"TssDelayedOnly");
}

int wmain(int argc, WCHAR **argv)
{
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc >= 2 && (!wcscmp(argv[1], L"share_svc") || !wcscmp(argv[1], L"own_svc") ||
                      !wcscmp(argv[1], L"hang_svc") || !wcscmp(argv[1], L"linger_svc") ||
                      !wcscmp(argv[1], L"sleep_task")))
        return run_service_mode(argc, argv);

    const WCHAR *mode = (argc >= 2) ? argv[1] : L"all";
    WCHAR logdir[MAX_PATH];
    if (argc >= 3) wcscpy(logdir, argv[2]);
    else {
        GetTempPathW(MAX_PATH, logdir);
        wcscat(logdir, L"tss1440");
        CreateDirectoryW(logdir, NULL);
    }
    wcscpy(g_logdir, logdir);

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (!scm) return 1;

    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"scm") || !wcscmp(mode, L"perf4")) test_perf4_hosts();
    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"scm") || !wcscmp(mode, L"scm6"))  test_scm6_share(logdir);
    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"scm") || !wcscmp(mode, L"scm7"))  test_scm7_reg(logdir);
    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"sv")  || !wcscmp(mode, L"scm8"))  test_scm8_timeout(logdir);
    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"sv")  || !wcscmp(mode, L"sv3"))   test_sv3_notify_a();
    if (!wcscmp(mode, L"all") || !wcscmp(mode, L"sv")  || !wcscmp(mode, L"sv2"))   test_sv2_sched(logdir);
    if (!wcscmp(mode, L"linger"))                         test_scm3_linger(logdir);
    if (!wcscmp(mode, L"delayed_check"))                  test_perf4_delayed_check();

    CloseServiceHandle(scm);
    if (!fails) printf("SERVICES STARTUP 1440 OK (%ls)\n", mode);
    else printf("SERVICES STARTUP 1440 FAIL (%ls): %d failures\n", mode, fails);
    fflush(stdout);
    return fails ? 1 : 0;
}
