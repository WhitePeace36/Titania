/*
 * sweep141_oracle.c - suite "q1440ses": sessions and tokens of started programs (question 133, services part of 122).
 *   attr      a child whose parent attribute names explorer.exe or another process, started from here
 *   service   a service: its plain child, a child whose parent attribute names explorer.exe, and what is left after its stop;
 *             the failure command and its child
 *   task      scheduled tasks with InteractiveToken, S4U and SYSTEM: the program, its child and grandchild
 * Every started copy of this program writes one line about itself: <exe> tell TAG DIR [CHAIN]. Nobody is logged off.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <tlhelp32.h>
#include <winsvc.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif

static WCHAR g_self[MAX_PATH];
static DWORD g_mysess;

/* ==== what a process says about itself ==== */
static DWORD find(const WCHAR *name, DWORD sess)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e;
    DWORD id = 0, x;
    e.dwSize = sizeof e;
    if (Process32FirstW(s, &e)) do if (!_wcsicmp(e.szExeFile, name) && ProcessIdToSessionId(e.th32ProcessID, &x) && x == sess) { id = e.th32ProcessID; break; } while (Process32NextW(s, &e));
    CloseHandle(s);
    return id;
}
static DWORD parent_of(DWORD pid, WCHAR *name)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e;
    DWORD id = 0;
    e.dwSize = sizeof e;
    wcscpy(name, L"gone");
    if (Process32FirstW(s, &e)) do if (e.th32ProcessID == pid) { id = e.th32ParentProcessID; break; } while (Process32NextW(s, &e));
    e.dwSize = sizeof e;
    if (id && Process32FirstW(s, &e)) do if (e.th32ProcessID == id) { wcscpy(name, e.szExeFile); break; } while (Process32NextW(s, &e));
    CloseHandle(s);
    return id;
}
static void about_me(char *o, size_t n)
{
    DWORD sess = 99, len, elev = 9, ui = 9, integ = 0, tid = 0;
    BOOL job = FALSE;
    HANDLE tok;
    BYTE b[256];
    int system = 0;
    WCHAR par[MAX_PATH], st[64] = L"none";
    HWINSTA ws = GetProcessWindowStation();
    if (ws) GetUserObjectInformationW(ws, UOI_NAME, st, sizeof st, NULL);
    if (!wcsncmp(st, L"Service-0x", 10)) wcscpy(st, L"Service-0x...");
    ProcessIdToSessionId(GetCurrentProcessId(), &sess);
    IsProcessInJob(GetCurrentProcess(), NULL, &job);
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        GetTokenInformation(tok, TokenElevation, &elev, sizeof elev, &len);
        GetTokenInformation(tok, TokenUIAccess, &ui, sizeof ui, &len);
        GetTokenInformation(tok, TokenSessionId, &tid, sizeof tid, &len);
        if (GetTokenInformation(tok, TokenUser, b, sizeof b, &len)) system = IsWellKnownSid(((TOKEN_USER *)b)->User.Sid, WinLocalSystemSid);
        if (GetTokenInformation(tok, TokenIntegrityLevel, b, sizeof b, &len)) integ = *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL *)b)->Label.Sid, 0);
    }
    parent_of(GetCurrentProcessId(), par);
    if (!_wcsnicmp(par, L"sweep141", 8)) wcscpy(par, L"probe");
    snprintf(o, n, "session=%s token_session_same=%d account=%s elevated=%lu integrity=%lX in_a_job=%d winsta=%ls parent=%ls", sess == 0 ? "0" : "users", tid == sess, system ? "SYSTEM" : "user", elev, integ, job, st, par);
}
static void say(const WCHAR *dir, const WCHAR *tag, const char *text)
{
    WCHAR p[MAX_PATH];
    HANDLE h;
    DWORD n;
    char b[600];
    int k = snprintf(b, sizeof b, "%lu %s", GetCurrentProcessId(), text);
    _snwprintf(p, MAX_PATH, L"%ls\\%ls.tmp", dir, tag);
    h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, b, (DWORD)k, &n, NULL);
    CloseHandle(h);
    { WCHAR q[MAX_PATH]; _snwprintf(q, MAX_PATH, L"%ls\\%ls.txt", dir, tag); MoveFileExW(p, q, MOVEFILE_REPLACE_EXISTING); }
}
/* the line of TAG, "" when none came within ms; pid gets the process */
static int heard(const WCHAR *tag, DWORD ms, char *o, DWORD *pid)
{
    WCHAR p[MAX_PATH], n[64];
    DWORD t0 = GetTickCount(), k = 0;
    *pid = 0; strcpy(o, "no_answer");
    _snwprintf(n, 64, L"%ls.txt", tag);
    path_in(p, n);
    do {
        HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            char b[600];
            char *q;
            ReadFile(h, b, sizeof b - 1, &k, NULL); CloseHandle(h); b[k] = 0;
            *pid = strtoul(b, &q, 10);
            strcpy(o, *q ? q + 1 : q);
            return 1;
        }
        Sleep(30);
    } while (GetTickCount() - t0 < ms);
    return 0;
}
static int alive(DWORD pid)
{
    HANDLE h = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : NULL;
    int a = h && WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    if (h) CloseHandle(h);
    return a;
}
static void kill(DWORD pid)
{
    HANDLE h = pid ? OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid) : NULL;
    if (h) { TerminateProcess(h, 0); WaitForSingleObject(h, 2000); CloseHandle(h); }
}
/* starts <self> tell TAG DIR CHAIN; parent: a process id for the parent attribute */
static DWORD go(const WCHAR *tag, const WCHAR *dir, int chain, DWORD parent, DWORD flags, DWORD *err)
{
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[3 * MAX_PATH];
    BYTE list[256];
    SIZE_T n = sizeof list;
    HANDLE p = NULL;
    BOOL b;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    if (parent) {
        p = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, parent);
        if (!p) { *err = GetLastError() + 100000; return 0; }
        si.lpAttributeList = (void *)list;
        InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &n);
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &p, sizeof p, NULL, NULL);
    }
    _snwprintf(cmd, 3 * MAX_PATH, L"\"%ls\" tell %ls \"%ls\" %d", g_self, tag, dir, chain);
    b = CreateProcessW(g_self, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | flags, NULL, NULL, &si.StartupInfo, &pi);
    *err = b ? 0 : GetLastError();
    if (!b) return 0;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return pi.dwProcessId;
}
/* chain 0: stay 40 s. 1: stay, and start TAG_child (0) first. 2: start TAG_child (chain 1) and exit at once. 9: exit at once */
static int tell_main(char **argv)
{
    WCHAR tag[64], dir[MAX_PATH], sub[80];
    char b[500];
    DWORD e;
    int chain = atoi(argv[4]);
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, tag, 64);
    MultiByteToWideChar(CP_ACP, 0, argv[3], -1, dir, MAX_PATH);
    about_me(b, sizeof b);
    say(dir, tag, b);
    _snwprintf(sub, 80, L"%ls_child", tag);
    if (chain == 1) go(sub, dir, 0, 0, 0, &e);
    if (chain == 2) { go(sub, dir, 1, 0, 0, &e); return 0; }
    if (chain == 9) return 0;
    Sleep(40000);
    return 0;
}

/* ==== attr ==== */
static void grp_attr(int arg)
{
    static const WCHAR *const who[] = { L"explorer.exe", L"winlogon.exe", L"services.exe", L"" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        DWORD target, err = 0, pid, id;
        char t[600];
        WCHAR tag[32];
        int up;
        if (!CASE("parent_%ls", i == 3 ? L"none" : who[i])) continue;
        target = i < 3 ? find(who[i], i == 2 ? 0 : g_mysess) : 0;
        if (i < 3 && !target) { SKIPROW("no_such_process_in_this_session"); continue; }
        _snwprintf(tag, 32, L"attr%d", i);
        pid = go(tag, g_dir, 9, target, 0, &err);
        up = pid ? heard(tag, 4000, t, &id) : 0;
        g_ret = pid != 0; g_err = err;
        ROW("%s", up ? t : "-");
    }
}

/* ==== the service: <exe> svc NAME DIR MODE ==== */
static SERVICE_STATUS_HANDLE g_sh_svc;
static HANDLE g_svcstop;
static WCHAR g_svcname[64], g_svcdir[MAX_PATH];
static int g_svcmode;
static void svc_state(DWORD st) { SERVICE_STATUS s; memset(&s, 0, sizeof s); s.dwServiceType = SERVICE_WIN32_OWN_PROCESS; s.dwCurrentState = st; s.dwControlsAccepted = st == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0; SetServiceStatus(g_sh_svc, &s); }
static DWORD WINAPI svc_ctl(DWORD c, DWORD t, void *d, void *x) { (void)t; (void)d; (void)x; if (c == SERVICE_CONTROL_STOP) SetEvent(g_svcstop); return 0; }
static DWORD g_user_session;
static void WINAPI svc_main(DWORD ac, LPWSTR *av)
{
    char b[500];
    DWORD e, x;
    (void)ac; (void)av;
    g_svcstop = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sh_svc = RegisterServiceCtrlHandlerExW(g_svcname, svc_ctl, NULL);
    svc_state(SERVICE_RUNNING);
    about_me(b, sizeof b); say(g_svcdir, g_svcmode ? L"svc_dies" : L"svc", b);
    if (g_svcmode) ExitProcess(1);          /* ends without SERVICE_STOPPED: the failure command runs */
    go(L"svcplain", g_svcdir, 1, 0, 0, &e);
    x = find(L"explorer.exe", g_user_session);
    e = 0;
    if (x) { if (!go(L"svcexpl", g_svcdir, 1, x, 0, &e)) { snprintf(b, sizeof b, "CreateProcessW=0/%lu (from 100000 on: OpenProcess)", e); say(g_svcdir, L"svcexpl", b); } }
    else say(g_svcdir, L"svcexpl", "no_explorer_in_the_users_session");
    x = find(L"winlogon.exe", g_user_session);
    if (x) { if (!go(L"svcwinl", g_svcdir, 9, x, 0, &e)) { snprintf(b, sizeof b, "CreateProcessW=0/%lu (from 100000 on: OpenProcess)", e); say(g_svcdir, L"svcwinl", b); } }
    WaitForSingleObject(g_svcstop, 30000);
    svc_state(SERVICE_STOPPED);
}
static int svc_start(char **argv)
{
    SERVICE_TABLE_ENTRYW t[2] = { { g_svcname, svc_main }, { NULL, NULL } };
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, g_svcname, 64);
    MultiByteToWideChar(CP_ACP, 0, argv[3], -1, g_svcdir, MAX_PATH);
    g_svcmode = atoi(argv[4]); g_user_session = strtoul(argv[5], NULL, 10);
    return !StartServiceCtrlDispatcherW(t);
}
static void grp_service(int arg)
{
    static const char *const names[] = { "the_service", "plain_child", "child_of_the_plain_child", "child_with_parent_explorer", "child_of_that_child", "child_with_parent_winlogon" };
    static const WCHAR *const tags[] = { L"svc", L"svcplain", L"svcplain_child", L"svcexpl", L"svcexpl_child", L"svcwinl" };
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), s, d;
    WCHAR cmd[3 * MAX_PATH], fail[3 * MAX_PATH], n1[40], n2[40];
    SERVICE_FAILURE_ACTIONSW fa;
    SC_ACTION act = { SC_ACTION_RUN_COMMAND, 0 };
    SERVICE_STATUS st;
    DWORD pid[8] = { 0 }, id, i, t0;
    char t[600];
    BOOL b;
    (void)arg;
    if (g_from > 1) return;
    if (!m) { INFO("setup", "OpenSCManager error=%lu", GetLastError()); return; }
    _snwprintf(n1, 40, L"q1440sesA%lu", GetTickCount()); _snwprintf(n2, 40, L"q1440sesB%lu", GetTickCount());
    _snwprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svc %ls \"%ls\" 0 %lu", g_self, n1, g_dir, g_mysess);
    s = CreateServiceW(m, n1, n1, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, cmd, NULL, NULL, NULL, NULL, NULL);
    b = s && StartServiceW(s, 0, NULL);
    INFO("setup", "created=%d started=%d error=%lu", s != NULL, b, b ? 0 : GetLastError());
    for (i = 0; i < 6; i++) {
        int up;
        if (!CASE("%s", names[i])) continue;
        up = b && heard(tags[i], 6000, t, &pid[i]);
        g_ret = up; g_err = SEED;
        ROW("%s", up ? t : "no_answer");
    }
    if (CASE("after_the_service_stopped")) {
        if (s) ControlService(s, SERVICE_CONTROL_STOP, &st);
        t0 = GetTickCount();
        while (s && QueryServiceStatus(s, &st) && st.dwCurrentState != SERVICE_STOPPED && GetTickCount() - t0 < 5000) Sleep(50);
        Sleep(1500);
        g_ret = 1; g_err = SEED;
        ROW("state=%lu alive: service=%d plain_child=%d its_child=%d child_with_parent_explorer=%d its_child=%d", st.dwCurrentState, alive(pid[0]), alive(pid[1]), alive(pid[2]), alive(pid[3]), alive(pid[4]));
    }
    for (i = 0; i < 6; i++) kill(pid[i]);
    if (s) { DeleteService(s); CloseServiceHandle(s); }
    /* the failure command */
    _snwprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svc %ls \"%ls\" 1 %lu", g_self, n2, g_dir, g_mysess);
    d = CreateServiceW(m, n2, n2, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, cmd, NULL, NULL, NULL, NULL, NULL);
    _snwprintf(fail, 3 * MAX_PATH, L"\"%ls\" tell failcmd \"%ls\" 1", g_self, g_dir);
    memset(&fa, 0, sizeof fa); fa.dwResetPeriod = 60; fa.lpCommand = fail; fa.cActions = 1; fa.lpsaActions = &act;
    b = d && ChangeServiceConfig2W(d, SERVICE_CONFIG_FAILURE_ACTIONS, &fa) && StartServiceW(d, 0, NULL);
    for (i = 0; i < 2; i++) {
        int up;
        if (!CASE("%s", i ? "child_of_the_failure_command" : "failure_command")) continue;
        up = b && heard(i ? L"failcmd_child" : L"failcmd", 6000, t, &pid[i]);
        g_ret = up; g_err = SEED;
        ROW("%s", up ? t : "no_answer");
    }
    if (CASE("after_the_failure_command_was_ended_and_the_service_deleted")) {
        kill(pid[0]);
        if (d) DeleteService(d);
        Sleep(1000);
        g_ret = 1; g_err = SEED;
        ROW("child_of_the_failure_command_alive=%d", alive(pid[1]));
    }
    kill(pid[1]);
    if (d) CloseServiceHandle(d);
    CloseServiceHandle(m);
    (void)id;
}

/* ==== task ==== */
static DWORD run_wait(WCHAR *cmd)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD c = 9999;
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;       /* no output of the tool in our rows */
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 100000 + GetLastError();
    if (WaitForSingleObject(pi.hProcess, 8000)) TerminateProcess(pi.hProcess, 9998);
    GetExitCodeProcess(pi.hProcess, &c);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return c;
}
static void grp_task(int arg)
{
    static const char *const kn[] = { "InteractiveToken.HighestAvailable", "InteractiveToken.LeastPrivilege", "S4U.HighestAvailable", "SYSTEM" };
    static const char *const kx[] = { "<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>", "<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>",
        "<LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel>", "<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>" };
    WCHAR user[256], x[3000], p[MAX_PATH], c[2 * MAX_PATH], tn[40];
    DWORD n = 256;
    int k, i;
    (void)arg;
    { WCHAR d[128], u[128]; GetEnvironmentVariableW(L"USERDOMAIN", d, 128); GetEnvironmentVariableW(L"USERNAME", u, 128); _snwprintf(user, n, L"%ls\\%ls", d, u); }
    for (k = 0; k < 4; k++) {
        HANDLE h;
        DWORD made, ran, pid[3] = { 0 }, w, ended;
        char t[3][600];
        WCHAR tag[3][48];
        int up[3];
        if (!CASE("%s", kn[k])) continue;
        _snwprintf(tn, 40, L"q1440ses_%lu_%d", GetCurrentProcessId(), k);
        _snwprintf(tag[0], 48, L"task%d", k); _snwprintf(tag[1], 48, L"task%d_child", k); _snwprintf(tag[2], 48, L"task%d_child_child", k);
        _snwprintf(x, 3000, L"\xFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Principals><Principal id=\"A\">%ls%ls%ls%hs</Principal></Principals>"
            L"<Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries></Settings><Actions Context=\"A\"><Exec><Command>\"%ls\"</Command><Arguments>tell %ls \"%ls\" 2</Arguments></Exec></Actions></Task>",
            k < 3 ? L"<UserId>" : L"", k < 3 ? user : L"", k < 3 ? L"</UserId>" : L"", kx[k], g_self, tag[0], g_dir);
        h = CreateFileW(path_in(p, L"task.xml"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(h, x, (DWORD)wcslen(x) * 2, &w, NULL); CloseHandle(h);
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /create /f /tn %ls /xml \"%ls\"", tn, p); made = run_wait(c);
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /run /tn %ls", tn); ran = run_wait(c);
        for (i = 0; i < 3; i++) up[i] = heard(tag[i], i ? 2500 : 6000, t[i], &pid[i]);
        Sleep(700);
        g_ret = up[0]; g_err = SEED;
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /end /tn %ls", tn);
        ROW("create=%lu run=%lu; program: %s; child: %s; grandchild: %s; program_has_ended=%d child_alive=%d grandchild_alive=%d", made, ran, t[0], t[1], t[2], !alive(pid[0]), alive(pid[1]), alive(pid[2]));
        if (CASE("%s.after_schtasks_end", kn[k])) { ended = run_wait(c); Sleep(700); g_ret = !ended; g_err = SEED; ROW("exit=%lu child_alive=%d grandchild_alive=%d", ended, alive(pid[1]), alive(pid[2])); }
        for (i = 0; i < 3; i++) kill(pid[i]);
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /delete /f /tn %ls", tn); run_wait(c);
    }
}
static void grp_here(int arg)
{
    char b[500];
    WCHAR par[MAX_PATH];
    DWORD x = find(L"explorer.exe", g_mysess);
    (void)arg;
    about_me(b, sizeof b);
    INFO("this_program", "%s", b);
    if (x) parent_of(x, par);
    INFO("explorer", "in_this_session=%d parent=%ls active_console_is_this_session=%d", x != 0, x ? par : L"-", WTSGetActiveConsoleSessionId() == g_mysess);
}

static const Group groups[] = {
    { "ses_env", grp_env, 0, 0, 5000 },
    { "here", grp_here, 0, 0, 5000 },
    { "attr", grp_attr, 0, 0, 15000 },
    { "ses_service", grp_service, 0, 0, 40000 },
    { "task", grp_task, 0, 0, 45000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    ProcessIdToSessionId(GetCurrentProcessId(), &g_mysess);
    if (argc == 5 && !strcmp(argv[1], "tell")) return tell_main(argv);
    if (argc == 6 && !strcmp(argv[1], "svc")) return svc_start(argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ses");
}
