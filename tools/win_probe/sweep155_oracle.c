/*
 * sweep155_oracle.c - suite "q1440job": tasks and services (question 150; the helpers of sweep141_oracle.c).
 *   taskjob   the job a task's program runs in: limits, breakaway, own jobs; tasks with GroupId, without LogonType, with a password
 *   schtasks  what LogonType schtasks.exe writes, and where such a task runs
 *   session0  a child whose parent attribute names a process of session 0
 *   resume    EnumServicesStatusExW: the resume value, and what follows when the last returned service is deleted
 * The account q1440u is made for the password tasks and deleted again. Frame and output: see q1440.h.
 */
#define main main_141
#define groups groups_141
#include "sweep141_oracle.c"
#undef main
#undef groups
#include <lm.h>
#ifdef _MSC_VER
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif

static BOOL in_job(HANDLE p) { BOOL j = 9; IsProcessInJob(p, NULL, &j); return j; }
static HANDLE quiet_child(DWORD flags, DWORD *err)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR c[2 * MAX_PATH];
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" quit", g_self);
    SetLastError(0);
    if (!CreateProcessW(g_self, c, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW | flags, NULL, NULL, &si, &pi)) { *err = GetLastError(); return NULL; }
    *err = 0; CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void end(HANDLE p) { if (p) { TerminateProcess(p, 0); WaitForSingleObject(p, 2000); CloseHandle(p); } }
/* the names of the job's processes: "name*count" */
static void job_names(char *o, size_t n)
{
    static BYTE b[4000]; JOBOBJECT_BASIC_PROCESS_ID_LIST *l = (void *)b; PROCESSENTRY32W e; HANDLE s; DWORD i; size_t k = 0;
    o[0] = 0; memset(b, 0, sizeof b); QueryInformationJobObject(NULL, JobObjectBasicProcessIdList, b, sizeof b, NULL);
    s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); e.dwSize = sizeof e;
    if (Process32FirstW(s, &e)) do for (i = 0; i < l->NumberOfProcessIdsInList; i++) if (l->ProcessIdList[i] == e.th32ProcessID && k + 60 < n) k += (size_t)snprintf(o + k, n - k, "%s%.40ls", k ? "," : "", e.szExeFile); while (Process32NextW(s, &e));
    CloseHandle(s);
}
static void job_report(char *o, size_t n)
{
    char nm[500];
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION x;
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ac;
    DWORD e1 = 0, e2, e3, e4 = 0, e5 = 0, eu = 0;
    HANDLE b, c, j, j2;
    BOOL inb = 9, inc = 9, a1 = 0, a2 = 0, me = in_job(GetCurrentProcess());
    job_names(nm, sizeof nm);
    memset(&x, 0, sizeof x); memset(&ui, 0, sizeof ui); memset(&ac, 0, sizeof ac);
    if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &x, sizeof x, NULL)) e1 = GetLastError();
    if (!QueryInformationJobObject(NULL, JobObjectBasicUIRestrictions, &ui, sizeof ui, NULL)) eu = GetLastError();
    QueryInformationJobObject(NULL, JobObjectBasicAccountingInformation, &ac, sizeof ac, NULL);
    b = quiet_child(CREATE_BREAKAWAY_FROM_JOB, &e2); if (b) inb = in_job(b);
    c = quiet_child(0, &e3); if (c) inc = in_job(c);
    j = CreateJobObjectW(NULL, NULL); j2 = CreateJobObjectW(NULL, NULL);
    if (c && !(a1 = AssignProcessToJobObject(j, c))) e4 = GetLastError();
    if (!(a2 = AssignProcessToJobObject(j2, GetCurrentProcess()))) e5 = GetLastError();
    snprintf(o, n, "in_a_job=%d limits=%lX/%lu ui_restrictions=%lX/%lu active=%lu priority_class=%lX; child: error=%lu in_a_job=%d; child with BREAKAWAY: error=%lu in_a_job=%d; own job for the child=%d/%lu for itself=%d/%lu; processes of the job: %s",
             me, x.BasicLimitInformation.LimitFlags, e1, ui.UIRestrictionsClass, eu, ac.ActiveProcesses, GetPriorityClass(GetCurrentProcess()), e3, inc, e2, inb, a1, e4, a2, e5, nm);
    end(b); end(c);
}
/* <exe> jobtell TAG DIR */
static int jobtell(char **argv)
{
    WCHAR tag[64], dir[MAX_PATH], t2[80];
    char b[1100];
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, tag, 64);
    MultiByteToWideChar(CP_ACP, 0, argv[3], -1, dir, MAX_PATH);
    about_me(b, sizeof b); say(dir, tag, b);
    job_report(b, sizeof b); _snwprintf(t2, 80, L"%ls_job", tag); say(dir, t2, b);
    return 0;
}
/* the output of a console tool as plain text */
static DWORD run_out(WCHAR *cmd, char *o, DWORD n)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    WCHAR f[MAX_PATH];
    DWORD c = 9999, k = 0, i, m = 0;
    HANDLE h = CreateFileW(path_in(f, L"out.txt"), GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h;
    if (CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, 10000)) TerminateProcess(pi.hProcess, 9998);
        GetExitCodeProcess(pi.hProcess, &c); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, o, n - 1, &k, NULL); CloseHandle(h);
    for (i = 0; i < k; i++) if (o[i]) o[m++] = o[i];
    o[m] = 0;
    return c;
}
static void element(const char *x, const char *name, char *o, size_t n)
{
    char a[40]; const char *p;
    snprintf(a, sizeof a, "<%s>", name); p = strstr(x, a);
    if (!p) { snprintf(o, n, "none"); return; }
    p += strlen(a); snprintf(o, n, "%.*s", (int)strcspn(p, "<"), p);
}
static WCHAR g_tn[60];
static void run_task(const WCHAR *tag, char *o, size_t n)
{
    WCHAR c[2 * MAX_PATH], t2[80];
    char a[600], b[1100];
    DWORD ran, pid;
    _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /run /tn %ls", g_tn); ran = run_wait(c);
    if (heard(tag, 6000, a, &pid)) { _snwprintf(t2, 80, L"%ls_job", tag); heard(t2, 5000, b, &pid); } else strcpy(b, "-");
    snprintf(o, n, "run=%lu; %s; job: %s", ran, a, b);
}
static void drop_task(void) { WCHAR c[MAX_PATH]; _snwprintf(c, MAX_PATH, L"schtasks.exe /delete /f /tn %ls", g_tn); run_wait(c); }
#define PW L"Q1440-pw!x9-Zz"
static int add_user(void)
{
    USER_INFO_1 u; LOCALGROUP_MEMBERS_INFO_3 m; DWORD e;
    memset(&u, 0, sizeof u); u.usri1_name = (WCHAR *)L"q1440u"; u.usri1_password = (WCHAR *)PW; u.usri1_priv = USER_PRIV_USER; u.usri1_flags = UF_SCRIPT;
    e = NetUserAdd(NULL, 1, (BYTE *)&u, NULL);
    m.lgrmi3_domainandname = (WCHAR *)L"q1440u"; NetLocalGroupAddMembers(NULL, L"Administrators", 3, (BYTE *)&m, 1);
    return (int)e;
}
static void grp_taskjob(int arg)
{
    static const struct { const char *n; const WCHAR *p; } k[] = {
        { "InteractiveToken", L"<UserId>%ls</UserId><LogonType>InteractiveToken</LogonType>" },
        { "UserId.no_LogonType", L"<UserId>%ls</UserId>" },
        { "UserId.no_LogonType.HighestAvailable", L"<UserId>%ls</UserId><RunLevel>HighestAvailable</RunLevel>" },
        { "GroupId_Users", L"<GroupId>S-1-5-32-545</GroupId>" },
        { "GroupId_Users.HighestAvailable", L"<GroupId>S-1-5-32-545</GroupId><RunLevel>HighestAvailable</RunLevel>" },
        { "GroupId_Administrators", L"<GroupId>S-1-5-32-544</GroupId>" },
        { "empty_principal", L"" }, { "no_principals", NULL },
        { "S4U", L"<UserId>%ls</UserId><LogonType>S4U</LogonType>" }, { "SYSTEM", L"<UserId>S-1-5-18</UserId>" } };
    static char x8[9000], out[1800];
    char lt[60], rb[1100];
    int i;
    (void)arg;
    if (CASE("this_program")) { job_report(rb, sizeof rb); g_ret = 1; g_err = SEED; ROW("%s", rb); }
    for (i = 0; i < 10; i++) {
        WCHAR user[256], d[128], u[128], pr[600], x[3000], p[MAX_PATH], c[2 * MAX_PATH], tag[40];
        HANDLE h; DWORD w, made;
        if (!CASE("%s", k[i].n)) continue;
        GetEnvironmentVariableW(L"USERDOMAIN", d, 128); GetEnvironmentVariableW(L"USERNAME", u, 128); _snwprintf(user, 256, L"%ls\\%ls", d, u);
        _snwprintf(g_tn, 60, L"q1440job_%lu_%d", GetCurrentProcessId(), i); _snwprintf(tag, 40, L"tj%d", i);
        pr[0] = 0; if (k[i].p) _snwprintf(pr, 600, k[i].p, user);
        _snwprintf(x, 3000, L"\xFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">%ls%ls%ls"
            L"<Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries></Settings><Actions%ls><Exec><Command>\"%ls\"</Command><Arguments>jobtell %ls \"%ls\"</Arguments></Exec></Actions></Task>",
            k[i].p ? L"<Principals><Principal id=\"A\">" : L"", pr, k[i].p ? L"</Principal></Principals>" : L"", k[i].p ? L" Context=\"A\"" : L"", g_self, tag, g_dir);
        h = CreateFileW(path_in(p, L"job.xml"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, x, (DWORD)wcslen(x) * 2, &w, NULL); CloseHandle(h);
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /create /f /tn %ls /xml \"%ls\"", g_tn, p); made = run_wait(c);
        _snwprintf(c, 2 * MAX_PATH, L"schtasks.exe /query /tn %ls /xml", g_tn); run_out(c, x8, sizeof x8); element(x8, "LogonType", lt, sizeof lt);
        if (!made) run_task(tag, out, sizeof out); else strcpy(out, "-");
        CALL(made); g_err = SEED;
        ROW("(schtasks /create) stored_LogonType=%s %s", lt, out);
        drop_task();
    }
}
static void grp_schtasks(int arg)
{
    static const struct { const char *n; const WCHAR *o; int user; } k[] = {
        { "no_ru", L"", 0 }, { "ru_rp", L"/ru q1440u /rp " PW, 1 }, { "ru_rp_highest", L"/ru q1440u /rl HIGHEST /rp " PW, 1 }, { "ru_rp_it", L"/ru q1440u /it /rp " PW, 1 },
        { "ru_rp_wrong", L"/ru q1440u /rp wrong", 1 }, { "ru_SYSTEM", L"/ru SYSTEM", 0 }, { "ru_NetworkService", L"/ru \"NT AUTHORITY\\NETWORK SERVICE\"", 0 }, { "ru_Users", L"/ru \"BUILTIN\\Users\"", 0 } };
    static char x8[9000], out[1800];
    int i;
    WCHAR all[2 * MAX_PATH], exe[MAX_PATH];
    (void)arg;
    /* a folder that every account may use */
    wcscpy(g_dir, L"C:\\q1440all"); CreateDirectoryW(g_dir, NULL); _snwprintf(all, 2 * MAX_PATH, L"icacls.exe %ls /grant *S-1-1-0:(OI)(CI)F", g_dir); run_wait(all);
    _snwprintf(exe, MAX_PATH, L"%ls\\p.exe", g_dir); CopyFileW(g_self, exe, FALSE); wcscpy(g_self, exe);
    for (i = 0; i < 8; i++) {
        WCHAR c[3 * MAX_PATH], tag[40]; char lt[60], rl[60]; DWORD made; int ue = 0;
        if (!CASE("create.%s", k[i].n)) continue;
        if (k[i].user && (ue = add_user()) != 0 && ue != NERR_UserExists) { char s[40]; snprintf(s, sizeof s, "NetUserAdd_%d", ue); SKIPROW(s); continue; }
        _snwprintf(g_tn, 60, L"q1440sch_%lu_%d", GetCurrentProcessId(), i); _snwprintf(tag, 40, L"sc%d", i);
        _snwprintf(c, 3 * MAX_PATH, L"schtasks.exe /create /f /tn %ls /sc once /st 23:59 /tr \"\\\"%ls\\\" jobtell %ls \\\"%ls\\\"\" %ls", g_tn, g_self, tag, g_dir, k[i].o); made = run_wait(c);
        _snwprintf(c, 3 * MAX_PATH, L"schtasks.exe /query /tn %ls /xml", g_tn); run_out(c, x8, sizeof x8); element(x8, "LogonType", lt, sizeof lt); element(x8, "RunLevel", rl, sizeof rl);
        if (!made) run_task(tag, out, sizeof out); else strcpy(out, "-");
        CALL(made); g_err = SEED;
        ROW("(exit code) LogonType=%s RunLevel=%s UserId=%d GroupId=%d %s", lt, rl, strstr(x8, "<UserId>") != NULL, strstr(x8, "<GroupId>") != NULL, out);
        drop_task(); if (k[i].user) NetUserDel(NULL, L"q1440u");
    }
    rmtree(g_dir);
}
static void debug_right(void)
{
    HANDLE t; TOKEN_PRIVILEGES p;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t)) return;
    p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &p.Privileges[0].Luid);
    AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); CloseHandle(t);
}
static void grp_session0(int arg)
{
    static const WCHAR *const who[] = { L"spoolsv.exe", L"svchost.exe", L"services.exe", L"wininit.exe" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        HANDLE s, h = NULL; PROCESSENTRY32W e; DWORD id = 0, x, err = 0, open = 0, pid; char t[600] = "-"; WCHAR tag[32]; int up = 0;
        if (!CASE("parent.%ls", who[i])) continue;
        debug_right();
        s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); e.dwSize = sizeof e;
        if (Process32FirstW(s, &e)) do if (!_wcsicmp(e.szExeFile, who[i]) && ProcessIdToSessionId(e.th32ProcessID, &x) && !x) {
            h = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, e.th32ProcessID); if (h) { id = e.th32ProcessID; CloseHandle(h); break; } open = GetLastError(); } while (Process32NextW(s, &e));
        CloseHandle(s);
        _snwprintf(tag, 32, L"s0_%d", i);
        if (id) { go(tag, g_dir, 9, id, 0, &err); up = heard(tag, 4000, t, &pid); }
        g_ret = up; g_err = err; g_exc = 0;
        ROW("(1: the child ran) OpenProcess=%d/%lu; %s", id != 0, id ? 0 : open, t);
    }
}
static void grp_resume(int arg)
{
    static const WCHAR *const nm[] = { L"Q1440a1", L"Q1440a2", L"Q1440a3", L"Q1440a4", L"Q1440a5", L"Q1440a6" };
    static const char *const wn[] = { "nothing_deleted", "the_last_returned_is_deleted", "the_next_one_is_deleted" };
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    int w, i, j;
    (void)arg;
    for (w = 0; w < 3; w++) {
        static BYTE b[8000]; SC_HANDLE s[6]; DWORD need, cnt, size = 400, res = 0, total = 0, after = 0, stop = 0, cnt0 = 0, gone = 0; int seen[6] = { 0 }, twice = 0, done = 0; BOOL ok; WCHAR last[260] = L"", next[260] = L"";
        if (!CASE("EnumServicesStatusExW.%s", wn[w])) continue;
        for (i = 0; i < 6; i++) s[i] = CreateServiceW(m, nm[i], nm[i], SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, L"C:\\q1440\\none.exe", NULL, NULL, NULL, NULL, NULL);
        do {
            ENUM_SERVICE_STATUS_PROCESSW *q = (void *)b;
            ok = EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, b, size, &need, &cnt, &res, NULL);
            if (!ok && GetLastError() != ERROR_MORE_DATA) break;
            if (!cnt) { if (size > 7000) break; size += 200; continue; }
            size = 400;
            if (done == 1) { wcscpy(next, q[0].lpServiceName); done = 2; }
            for (j = 0; j < (int)cnt; j++) for (i = 0; i < 6; i++) if (!_wcsicmp(q[j].lpServiceName, nm[i]) && seen[i]++) twice++;
            total += cnt;
            wcsncpy(last, q[cnt - 1].lpServiceName, 259);
            for (i = 0; i < 6; i++) if (!done && !_wcsicmp(last, nm[i]) && i < 5) {
                j = w == 1 ? i : w == 2 ? i + 1 : -1; after = (DWORD)i + 1; done = 1; stop = res; cnt0 = total;
                if (j >= 0) { DeleteService(s[j]); CloseServiceHandle(s[j]); s[j] = NULL; Sleep(300); { SC_HANDLE o = OpenServiceW(m, nm[j], SERVICE_QUERY_STATUS); gone = o ? 0 : GetLastError(); if (o) CloseServiceHandle(o); } }
            }
        } while (!ok);
        g_ret = ok; g_err = SEED; g_exc = 0;
        ROW("seen=%d%d%d%d%d%d twice=%d; stopped_after=a%lu then_came=%ls; resume_value=%s count_so_far=%s at_the_end=%lu; OpenService after the deletion=%lu", seen[0], seen[1], seen[2], seen[3], seen[4], seen[5], twice, after, wcsncmp(next, L"Q1440", 5) ? L"another" : next, stop == cnt0 ? "the_count" : stop > cnt0 ? "more_than_the_count" : "less", "-", res, gone);
        for (i = 0; i < 6; i++) if (s[i]) { DeleteService(s[i]); CloseServiceHandle(s[i]); }
    }
    CloseServiceHandle(m);
}
static const Group groups[] = {
    { "job_env", grp_env, 0, 0, 5000 },
    { "session0", grp_session0, 0, 0, 15000 },
    { "resume", grp_resume, 0, 0, 8000 },
    { "taskjob", grp_taskjob, 0, 0, 50000 },
    { "schtasks", grp_schtasks, 0, 0, 50000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    ProcessIdToSessionId(GetCurrentProcessId(), &g_mysess);
    if (argc == 2 && !strcmp(argv[1], "quit")) return 0;
    if (argc == 4 && !strcmp(argv[1], "jobtell")) return jobtell(argv);
    if (argc == 5 && !strcmp(argv[1], "tell")) return tell_main(argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440job");
}
