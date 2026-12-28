/* Service control manager: install this program as a service, start it, control it, stop and
 * delete it. Run without arguments; the SCM starts the copy that runs as the service ("service"). */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sddl.h>
#include <shlobj.h>
#include "linux_id.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define NAME L"TitaniaTestSvc"
BOOL WINAPI SetServiceBits(SERVICE_STATUS_HANDLE, DWORD, BOOL, BOOL);   /* (lmserver.h) */
static SERVICE_STATUS_HANDLE sh;
static SERVICE_STATUS ss;
static HANDLE stop_ev;
static char marker[MAX_PATH];

static void report(DWORD state)
{
    ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS; ss.dwCurrentState = state;
    ss.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN : 0;
    SetServiceStatus(sh, &ss);
}
static DWORD WINAPI handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN || code == SERVICE_CONTROL_PRESHUTDOWN) {   /* (as most services) */
        report(SERVICE_STOP_PENDING); SetEvent(stop_ev); return NO_ERROR;
    }
    if (code == 200) {   /* custom control: leave a mark the client can see */
        FILE *f = fopen(marker, "a"); if (f) { fputs("control200\n", f); fclose(f); }
        return NO_ERROR;
    }
    if (code == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}
static void WINAPI service_main(DWORD argc, WCHAR **argv)
{
    sh = RegisterServiceCtrlHandlerExW(NAME, handler, NULL);
    stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    FILE *f = fopen(marker, "w");
    /* the system's environment and System32, nothing of the caller's (review 162 M4) */
    WCHAR cwd[MAX_PATH] = L"", sys[MAX_PATH] = L"";
    GetCurrentDirectoryW(MAX_PATH, cwd); GetWindowsDirectoryW(sys, MAX_PATH);
    /* (a 32-bit service: Titania reports the redirected SysWOW64 for a System32 current directory; Windows keeps the name) */
    wcscat(sys, sizeof(void *) == 4 && !_wcsicmp(cwd + wcslen(sys), L"\\SysWOW64") ? L"\\SysWOW64" : L"\\system32");
    int callervar = GetEnvironmentVariableW(L"TITANIA_TEST_CALLER_VAR", NULL, 0) != 0;
    /* SetServiceBits takes this service's status handle only (it accepted anything) */
    SetLastError(0xdeadbeef);
    int bits = SetServiceBits(sh, 0x00400000, TRUE, TRUE) && SetServiceBits(sh, 0x00400000, FALSE, FALSE) &&
               !SetServiceBits(NULL, 0x00400000, TRUE, TRUE) && GetLastError() == ERROR_INVALID_HANDLE;
    if (f) { fprintf(f, "argc=%lu argv0=%ls argv1=%ls admin=%d callervar=%d cwd32=%d bits=%d (%ls)\n", argc, argc > 0 ? argv[0] : L"", argc > 1 ? argv[1] : L"", IsUserAnAdmin() ? 1 : 0,
                     callervar, !_wcsicmp(cwd, sys) || (wcslen(cwd) == wcslen(sys) + 1 && !_wcsnicmp(cwd, sys, wcslen(sys))), bits, cwd); fclose(f); }
    report(SERVICE_RUNNING);
    WaitForSingleObject(stop_ev, INFINITE);
    report(SERVICE_STOPPED);
}

static DWORD wait_state(SC_HANDLE svc, DWORD want)
{
    SERVICE_STATUS st = { 0 };
    for (int i = 0; i < 100; i++) { if (QueryServiceStatus(svc, &st) && st.dwCurrentState == want) break; Sleep(100); }
    return st.dwCurrentState;
}

/* ---- enumeration and configuration queries (round 2). Bugs: EnumServicesStatusA/W and
 * EnumServicesStatusExA did not exist; EnumServicesStatusExW reported ERROR_INVALID_HANDLE for NULL
 * output pointers, took any type/state, ignored the SCM handle's rights and the group, had no resume
 * handle and returned nothing when the buffer was short; QueryServiceConfig2 treated level 7 as
 * delayed auto-start, wrote an empty description instead of NULL, had no ERROR_INVALID_ADDRESS;
 * ChangeServiceConfig2 kept nothing but the description. */
typedef struct { DWORD cTriggers; void *pTriggers; BYTE *pReserved; } trigger_info_t;   /* SERVICE_TRIGGER_INFO (not in mingw's headers) */
static void test_enum_config(SC_HANDLE svc)
{
    DWORD need = 0xdeadbeef, count = 0xdeadbeef, resume = 0, total, all;
    SC_HANDLE weak = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT), scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusW(NULL, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, NULL, &count, NULL) && GetLastError() == ERROR_INVALID_ADDRESS && count == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusA(scm, 0, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && need == 0 && count == 0);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusA(scm, SERVICE_WIN32, 7, NULL, 0, &need, &count, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusW(weak, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED && need == 0);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusExW(scm, 1, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL, NULL) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef); CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL, L"no such group") && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    /* the size, then everything; the A call reports the same size */
    DWORD needA = 0;
    CHECK(!EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL) && GetLastError() == ERROR_MORE_DATA && need > 0 && count == 0);
    CHECK(!EnumServicesStatusA(scm, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &needA, &count, NULL) && GetLastError() == ERROR_MORE_DATA && needA == need);
    total = need;
    BYTE *buf = malloc(total);
    CHECK(EnumServicesStatusW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)buf, total, &need, &count, NULL) && need == 0 && count > 2);
    all = count;
    ENUM_SERVICE_STATUSW *e = (ENUM_SERVICE_STATUSW *)buf; int mine = 0;
    for (DWORD i = 0; i < count; i++) { if (!wcscmp(e[i].lpServiceName, NAME)) mine++; if (i) CHECK(_wcsicmp(e[i - 1].lpServiceName, e[i].lpServiceName) < 0); }
    CHECK(mine == 1);
    CHECK(EnumServicesStatusA(scm, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSA *)buf, total, &need, &count, NULL) && count == all &&
          ((ENUM_SERVICE_STATUSA *)buf)[0].lpServiceName[0]);
    /* a short buffer: part of them, the rest through the resume handle */
    DWORD part = 2 * sizeof(ENUM_SERVICE_STATUS_PROCESSW) + 200;
    resume = 0;
    CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, part, &need, &count, &resume, NULL) && GetLastError() == ERROR_MORE_DATA);
    DWORD got = count;
    CHECK(count >= 1 && count < all && resume == count && need > 0);
    DWORD rem = need;
    BYTE *rest = malloc(rem);
    CHECK(rest && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, rest, rem, &need, &count, &resume, NULL));
    CHECK(got + count == all && resume == 0 && need == 0);
    free(rest);
    /* the group filter: "" is the services without one */
    CHECK(!EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count, NULL, "") && GetLastError() == ERROR_MORE_DATA && need > 0);
    free(buf);
    CloseServiceHandle(weak); CloseServiceHandle(scm);

    /* QueryServiceConfig2 */
    BYTE cb[512]; SERVICE_DESCRIPTIONA *da = (SERVICE_DESCRIPTIONA *)cb; SERVICE_DESCRIPTIONW *dw = (SERVICE_DESCRIPTIONW *)cb;
    SetLastError(0xdeadbeef); CHECK(!QueryServiceConfig2A(svc, 0xfff0, cb, sizeof cb, NULL) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef); CHECK(!QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, cb, sizeof cb, NULL) && GetLastError() == ERROR_INVALID_ADDRESS);
    SERVICE_DESCRIPTIONA set = { (char *)"" };
    CHECK(ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &set));
    da->lpDescription = (char *)1;
    CHECK(QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, cb, sizeof cb, &need) && !da->lpDescription && need == sizeof(SERVICE_DESCRIPTIONA));
    set.lpDescription = (char *)"Description";
    CHECK(ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &set));
    set.lpDescription = NULL;   /* NULL: unchanged */
    CHECK(ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &set));
    SetLastError(0xdeadbeef); CHECK(!QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, cb, sizeof(SERVICE_DESCRIPTIONA), &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                                    need == sizeof(SERVICE_DESCRIPTIONA) + 12 * sizeof(WCHAR));   /* UTF-16 size in the A call, as Windows */
    CHECK(QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, cb, need, &need) && !strcmp(da->lpDescription, "Description"));
    CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, cb, sizeof cb, &need) && !wcscmp(dw->lpDescription, L"Description"));
    SERVICE_PRESHUTDOWN_INFO pi = { 0 }; SERVICE_DELAYED_AUTO_START_INFO di = { 5 };
    CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, (BYTE *)&pi, sizeof pi, &need) && need == sizeof pi && pi.dwPreshutdownTimeout == 10000 /* Windows 11 26100 */);
    pi.dwPreshutdownTimeout = 1234; CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, &pi));
    pi.dwPreshutdownTimeout = 0; CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, (BYTE *)&pi, sizeof pi, &need) && pi.dwPreshutdownTimeout == 1234);
    CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (BYTE *)&di, sizeof di, &need) && need == sizeof di && di.fDelayedAutostart == 0);
    di.fDelayedAutostart = 3; SetLastError(0xdeadbeef); CHECK(!ChangeServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &di) && GetLastError() == ERROR_INVALID_PARAMETER);
    di.fDelayedAutostart = 1; CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &di));
    di.fDelayedAutostart = 7; CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (BYTE *)&di, sizeof di, &need) && di.fDelayedAutostart == 1);
    SERVICE_REQUIRED_PRIVILEGES_INFOW rp = { (WCHAR *)L"SeChangeNotifyPrivilege\0SeImpersonatePrivilege\0" };
    CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &rp));
    CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, cb, sizeof cb, &need));
    rp = *(SERVICE_REQUIRED_PRIVILEGES_INFOW *)cb;
    CHECK(!wcscmp(rp.pmszRequiredPrivileges, L"SeChangeNotifyPrivilege") && !wcscmp(rp.pmszRequiredPrivileges + 24, L"SeImpersonatePrivilege") && !rp.pmszRequiredPrivileges[24 + 23]);
    SetLastError(0xdeadbeef); CHECK(!ChangeServiceConfig2W(svc, 10, &di) && GetLastError() == ERROR_INVALID_LEVEL);
    /* levels 2 and 8: the real (pointer-aligned) structure sizes, every byte written (review of round 2:
     * x64 reported 36/20 and left the upper half of lpsaActions alone) */
    {
        BYTE fb[64]; DWORD fn = 0;
        memset(fb, 0xcc, sizeof fb);
        CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, fb, sizeof fb, &fn) && fn == sizeof(SERVICE_FAILURE_ACTIONSW));
        SERVICE_FAILURE_ACTIONSW *fa = (SERVICE_FAILURE_ACTIONSW *)fb;
        CHECK(!fa->lpsaActions && !fa->cActions && !fa->lpRebootMsg && !fa->lpCommand && fb[sizeof(SERVICE_FAILURE_ACTIONSW)] == 0xcc);
        for (DWORD i = 0; i < sizeof(SERVICE_FAILURE_ACTIONSW); i++) if (fb[i]) { CHECK(!"failure actions byte left unwritten"); break; }
        SetLastError(0xdeadbeef); CHECK(!QueryServiceConfig2A(svc, SERVICE_CONFIG_FAILURE_ACTIONS, fb, sizeof(SERVICE_FAILURE_ACTIONSA) - 1, &fn) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && fn == sizeof(SERVICE_FAILURE_ACTIONSA));
        memset(fb, 0xcc, sizeof fb);
        fn = 0x55555555u;
        SetLastError(0xdeadbeef); CHECK(!QueryServiceConfig2W(svc, SERVICE_CONFIG_TRIGGER_INFO, fb, 4, &fn) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && fn == sizeof(trigger_info_t));
        fn = 0x55555555u;
        CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_TRIGGER_INFO, fb, sizeof fb, &fn) && fn == 0x55555555u);
        for (DWORD i = 0; i < sizeof(trigger_info_t); i++) if (fb[i]) { CHECK(!"trigger info byte left unwritten"); break; }
    }
    /* QueryServiceStatusEx */
    SERVICE_STATUS_PROCESS sp;
    SetLastError(0xdeadbeef); CHECK(!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, NULL) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdeadbeef); CHECK(!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp - 1, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == sizeof sp);
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need) && sp.dwCurrentState == SERVICE_STOPPED && sp.dwProcessId == 0);
}


/* ---- review 162: rights, the control channel ---- */
#define NAME2 L"TitaniaTestSvc2"
static SC_HANDLE install(SC_HANDLE scm, const WCHAR *name, const WCHAR *image)
{
    SC_HANDLE old = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);   /* left over from an earlier run */
    if (old) { SERVICE_STATUS st; ControlService(old, SERVICE_CONTROL_STOP, &st); wait_state(old, SERVICE_STOPPED); DeleteService(old); CloseServiceHandle(old); }
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    if (!image) { GetModuleFileNameW(NULL, self, MAX_PATH); image = self; }
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" service", image);
    return CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
}
static void remove_svc(SC_HANDLE scm, const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!h) return;
    SERVICE_STATUS st;
    if (ControlService(h, SERVICE_CONTROL_STOP, &st)) wait_state(h, SERVICE_STOPPED);
    CHECK(DeleteService(h));
    CloseServiceHandle(h);
}
static int count_lines(const char *what)
{
    char line[256]; int n = 0;
    FILE *f = fopen(marker, "r");
    if (f) { while (fgets(line, sizeof line, f)) if (strstr(line, what)) n++; fclose(f); }
    return n;
}
static BOOL set_priv(const WCHAR *name, BOOL on)
{
    HANDLE t; TOKEN_PRIVILEGES tp = { 1 };
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return FALSE;
    BOOL ok = LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid);
    tp.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
    ok = ok && AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(t);
    return ok;
}
/* the caller's token decides, also a thread's that impersonates: a restricted or a low-IL token of an administrator
 * gets what the descriptor grants it, not everything (review 162 M1: the process's elevation decided) */
static void denied_to_caller(SC_HANDLE scm, const char *what)
{
    SetLastError(0xdeadbeef);
    SC_HANDLE h = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (h || GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL %s: OpenSCManager(CREATE_SERVICE) %p, error %lu\n", what, (void *)h, GetLastError()); fails++; }
    if (h) CloseServiceHandle(h);
    SetLastError(0xdeadbeef);
    h = OpenServiceW(scm, NAME, SERVICE_CHANGE_CONFIG);
    if (h || GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL %s: OpenService(CHANGE_CONFIG) %p, error %lu\n", what, (void *)h, GetLastError()); fails++; }
    if (h) CloseServiceHandle(h);
    SetLastError(0xdeadbeef);
    h = CreateServiceW(scm, L"TitaniaTestSvcImp", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                       L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
    if (h || GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL %s: CreateService %p, error %lu\n", what, (void *)h, GetLastError()); fails++; }
    if (h) { DeleteService(h); CloseServiceHandle(h); }
}
typedef LONG (NTAPI *ntqo_t)(HANDLE, int, void *, ULONG, ULONG *);
static void test_rights_162(SC_HANDLE scm)
{
    HANDLE proc, tok;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    /* restricted (Chromium's sandbox: only Everyone may count), impersonated: not even the SCM's connect */
    PSID world = NULL; SID_IDENTIFIER_AUTHORITY wa = SECURITY_WORLD_SID_AUTHORITY;
    CHECK(AllocateAndInitializeSid(&wa, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world));
    SID_AND_ATTRIBUTES rs = { world, 0 };
    if (CreateRestrictedToken(proc, 0, 0, NULL, 0, NULL, 1, &rs, &tok)) {
        CHECK(ImpersonateLoggedOnUser(tok));
        denied_to_caller(scm, "restricted");
        SetLastError(0xdeadbeef); CHECK(OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(RevertToSelf());
        CloseHandle(tok);
    } else { printf("FAIL CreateRestrictedToken: %lu\n", GetLastError()); fails++; }
    FreeSid(world);
    /* the same administrator at low integrity, impersonated (as a server for a low-IL client): no write-up */
    if (DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &tok)) {
        PSID low = NULL; SID_IDENTIFIER_AUTHORITY ma = SECURITY_MANDATORY_LABEL_AUTHORITY;
        CHECK(AllocateAndInitializeSid(&ma, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low));
        TOKEN_MANDATORY_LABEL ml = { { low, SE_GROUP_INTEGRITY } };
        CHECK(SetTokenInformation(tok, TokenIntegrityLevel, &ml, sizeof ml + GetLengthSid(low)));
        CHECK(SetThreadToken(NULL, tok));
        denied_to_caller(scm, "low IL");
        SC_HANDLE h = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);   /* reading is not writing up */
        CHECK(h != NULL);
        if (h) CloseServiceHandle(h);
        CHECK(RevertToSelf());
        FreeSid(low);
        CloseHandle(tok);
    } else { printf("FAIL DuplicateTokenEx: %lu\n", GetLastError()); fails++; }
    CloseHandle(proc);
    /* ACCESS_SYSTEM_SECURITY: only with SeSecurityPrivilege enabled, else ERROR_PRIVILEGE_NOT_HELD (L1: dropped silently) */
    BYTE buf[4096]; DWORD need;
    set_priv(L"SeSecurityPrivilege", FALSE);
    SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, NAME, ACCESS_SYSTEM_SECURITY | READ_CONTROL) == NULL && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    SetLastError(0xdeadbeef); CHECK(OpenSCManagerW(NULL, NULL, ACCESS_SYSTEM_SECURITY) == NULL && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    CHECK(set_priv(L"SeSecurityPrivilege", TRUE));
    SC_HANDLE q = OpenServiceW(scm, NAME, ACCESS_SYSTEM_SECURITY | READ_CONTROL);
    CHECK(q && QueryServiceObjectSecurity(q, SACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
    if (q) CloseServiceHandle(q);
    set_priv(L"SeSecurityPrivilege", FALSE);
    /* FAILURE_ACTIONS with a restart needs SERVICE_START too (L3) */
    SC_ACTION act = { SC_ACTION_RESTART, 1000 };
    SERVICE_FAILURE_ACTIONSW fa = { 60, NULL, NULL, 1, &act };
    q = OpenServiceW(scm, NAME, SERVICE_CHANGE_CONFIG);
    SetLastError(0xdeadbeef); CHECK(q && !ChangeServiceConfig2W(q, SERVICE_CONFIG_FAILURE_ACTIONS, &fa) && GetLastError() == ERROR_ACCESS_DENIED);
    act.Type = SC_ACTION_NONE;
    CHECK(q && ChangeServiceConfig2W(q, SERVICE_CONFIG_FAILURE_ACTIONS, &fa));
    if (q) CloseServiceHandle(q);
    act.Type = SC_ACTION_RESTART;
    q = OpenServiceW(scm, NAME, SERVICE_CHANGE_CONFIG | SERVICE_START);
    CHECK(q && ChangeServiceConfig2W(q, SERVICE_CONFIG_FAILURE_ACTIONS, &fa));
    if (q) CloseServiceHandle(q);
    /* GENERIC_WRITE on the SCM: CREATE_SERVICE | MODIFY_BOOT_CONFIG (L4). (An SC_HANDLE is no kernel handle on
     * Windows: NtQueryObject fails there, and the check is skipped.) */
    SC_HANDLE w = OpenSCManagerW(NULL, NULL, GENERIC_WRITE);
    ntqo_t ntqo = (ntqo_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    ULONG obi[14] = { 0 };
    CHECK(w != NULL);
    if (w && ntqo && !ntqo(w, 0, obi, sizeof obi, NULL)) CHECK((obi[1] & 0x20022) == 0x20022);
    if (w) CloseServiceHandle(w);
    /* the SCM's own descriptor is kept (L2: SetServiceObjectSecurity reported success and kept nothing) */
    WCHAR *orig = NULL, *now = NULL;
    CHECK(QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) &&
          ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &orig, NULL));
    PSECURITY_DESCRIPTOR sd = NULL;
    WCHAR more[1024];
    swprintf(more, 1024, L"%ls(A;;CC;;;WD)", orig ? orig : L"D:");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(more, SDDL_REVISION_1, &sd, NULL));
    CHECK(SetServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, sd));
    LocalFree(sd);
    CHECK(QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) &&
          ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &now, NULL) && now && wcsstr(now, L"(A;;CC;;;WD)"));
    sd = NULL;
    CHECK(orig && ConvertStringSecurityDescriptorToSecurityDescriptorW(orig, SDDL_REVISION_1, &sd, NULL) && SetServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, sd));
    if (sd) LocalFree(sd);
    if (orig) LocalFree(orig);
    if (now) LocalFree(now);
}
/* a handle grants what it was opened with, also to an administrator (bug: OpenService ignored the access mask,
 * CreateService ignored the SCM handle's SC_MANAGER_CREATE_SERVICE, the default descriptor was a NULL DACL) */
static void test_rights(SC_HANDLE scm)
{
    SC_HANDLE q = OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS);
    CHECK(q != NULL);
    SERVICE_STATUS st; BYTE buf[4096]; DWORD need;
    CHECK(QueryServiceStatus(q, &st));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(q, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!ControlService(q, SERVICE_CONTROL_STOP, &st) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!ControlService(q, SERVICE_CONTROL_INTERROGATE, &st) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!ControlService(q, 200, &st) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!QueryServiceConfigW(q, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!ChangeServiceConfigW(q, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    SERVICE_DESCRIPTIONW d = { (WCHAR *)L"x" };
    SetLastError(0xdeadbeef); CHECK(!ChangeServiceConfig2W(q, SERVICE_CONFIG_DESCRIPTION, &d) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!DeleteService(q) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(!QueryServiceObjectSecurity(q, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseServiceHandle(q);
    SetLastError(0xdeadbeef);
    q = OpenServiceW(scm, NAME, 0);   /* Win11: zero desired access -> ERROR_ACCESS_DENIED */
    CHECK(q == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    /* GENERIC_READ: query config, status, interrogate, the descriptor (Windows' default for a service) */
    q = OpenServiceW(scm, NAME, GENERIC_READ);
    CHECK(q && QueryServiceConfigW(q, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, &need));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(q, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    need = 0;
    SetLastError(0xdeadbeef); CHECK(!QueryServiceObjectSecurity(q, DACL_SECURITY_INFORMATION, buf, 4, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 20);
    CHECK(QueryServiceObjectSecurity(q, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
    BOOL present = FALSE, def = FALSE; ACL *dacl = NULL; PSID owner = NULL;
    CHECK(GetSecurityDescriptorDacl(buf, &present, &dacl, &def) && present && dacl && dacl->AceCount == 4);
    WCHAR *sddl = NULL;
    CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, NULL) && sddl && wcsstr(sddl, L"(A;;CCLCSWLOCRRC;;;IU)"));
    if (sddl) LocalFree(sddl);
    CHECK(GetSecurityDescriptorOwner(buf, &owner, &def) && owner && IsWellKnownSid(owner, WinLocalSystemSid));
    SetLastError(0xdeadbeef); CHECK(!QueryServiceObjectSecurity(q, SACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseServiceHandle(q);
    /* an elevated administrator may ask for everything; MAXIMUM_ALLOWED */
    q = OpenServiceW(scm, NAME, MAXIMUM_ALLOWED);
    CHECK(q && QueryServiceConfigW(q, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, &need));
    CloseServiceHandle(q);
    /* CreateService needs SC_MANAGER_CREATE_SERVICE on the SCM handle */
    SC_HANDLE weak = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SetLastError(0xdeadbeef); CHECK(!CreateServiceW(weak, L"TitaniaTestSvcWeak", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                                     L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(OpenServiceW(scm, L"TitaniaTestSvcWeak", SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    /* the SCM's own descriptor; SetServiceObjectSecurity without the right */
    CHECK(QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
    SetLastError(0xdeadbeef); CHECK(!QueryServiceObjectSecurity(weak, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseServiceHandle(weak);
    q = OpenServiceW(scm, NAME, READ_CONTROL);
    SetLastError(0xdeadbeef); CHECK(q && !SetServiceObjectSecurity(q, DACL_SECURITY_INFORMATION, buf) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseServiceHandle(q);
    test_rights_162(scm);
}
/* peer DIR: the service runs while tests/tasksched_peer.py (a program that is not Titania) knocks at its control
 * channel; then a client of another protocol is refused cleanly and the channel still serves */
static int peer_mode(const char *dir)
{
    char ready[MAX_PATH], go[MAX_PATH];
    snprintf(ready, sizeof ready, "%s\\ready", dir); snprintf(go, sizeof go, "%s\\go", dir);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE svc = scm ? install(scm, NAME, NULL) : NULL;
    CHECK(svc != NULL);
    if (!svc) return 1;
    DeleteFileA(marker);
    CHECK(StartServiceW(svc, 0, NULL) && wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    SERVICE_STATUS_PROCESS sp; DWORD need;
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need) && sp.dwProcessId);
    FILE *f = fopen(ready, "w"); if (f) { fprintf(f, "%lu", linux_id(sp.dwProcessId)); fclose(f); }   /* whose channel it is */
    int i;
    for (i = 0; i < 300 && GetFileAttributesA(go) == INVALID_FILE_ATTRIBUTES; i++) Sleep(100);
    CHECK(i < 300);
    SERVICE_STATUS st;
    CHECK(count_lines("control200") == 0);   /* the foreign program's request was not served */
    CHECK(ControlService(svc, 200, &st) && count_lines("control200") == 1);
    /* another protocol version (another Titania): refused, nothing delivered to the handler */
    SetEnvironmentVariableA("TITANIA_TEST_SCM_TAG", "tsc1");
    SetLastError(0xdeadbeef); CHECK(!ControlService(svc, 200, &st) && GetLastError() == ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    SetEnvironmentVariableA("TITANIA_TEST_SCM_TAG", NULL);
    CHECK(count_lines("control200") == 1);
    CHECK(ControlService(svc, 200, &st) && count_lines("control200") == 2);
    CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st) && wait_state(svc, SERVICE_STOPPED) == SERVICE_STOPPED);
    CHECK(DeleteService(svc));
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    DeleteFileA(marker);
    if (!fails) printf("SERVICES PEER OK\n");
    return fails != 0;
}
/* cross IMAGE: the other architecture's build of this program as the service */
static int cross_mode(const char *image)
{
    WCHAR img[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, image, -1, img, MAX_PATH);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE svc = scm ? install(scm, NAME, img) : NULL;
    CHECK(svc != NULL);
    if (!svc) return 1;
    DeleteFileA(marker);
    const WCHAR *args[] = { L"cross-arg" };
    CHECK(StartServiceW(svc, 1, args) && wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    SERVICE_STATUS_PROCESS sp; DWORD n; SERVICE_STATUS st;
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &n) && sp.dwProcessId && sp.dwProcessId != GetCurrentProcessId());
    CHECK(ControlService(svc, SERVICE_CONTROL_INTERROGATE, &st) && st.dwCurrentState == SERVICE_RUNNING);
    CHECK(ControlService(svc, 200, &st) && count_lines("control200") == 1);
    CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st) && wait_state(svc, SERVICE_STOPPED) == SERVICE_STOPPED);
    CHECK(count_lines("argc=2 argv0=TitaniaTestSvc argv1=cross-arg") == 1);
    CHECK(DeleteService(svc));
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    DeleteFileA(marker);
    if (!fails) printf("SERVICES CROSS OK\n");
    return fails != 0;
}
/* Schedule's DACL hardened by uac-setup (interactive users: query status only), and Windows' default one */
#define SCHED_HARD L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LC;;;IU)"
#define SCHED_DEFAULT L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
/* TITANIA_UAC=1. uac-setup (elevated, this program's manifest): NAME with the default descriptor, NAME2 one that lets
 * interactive users start and stop it (as launchers' updater services do); uac-user (RunAsInvoker: the filtered
 * token): what an unelevated caller may and may not do; uac-cleanup (elevated) */
static int uac_mode(const char *m)
{
    if (!strcmp(m, "uac-setup")) {
        CHECK(IsUserAnAdmin());
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        SC_HANDLE a = scm ? install(scm, NAME, NULL) : NULL, b = scm ? install(scm, NAME2, NULL) : NULL;
        CHECK(a && b);
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLOCRRC;;;IU)",
                                                                   SDDL_REVISION_1, &sd, NULL));
        CHECK(b && SetServiceObjectSecurity(b, DACL_SECURITY_INFORMATION, sd));
        BYTE buf[1024]; DWORD need; PSID owner = NULL; BOOL def;
        /* only the DACL changed: the owner is still LocalSystem */
        CHECK(b && QueryServiceObjectSecurity(b, OWNER_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetSecurityDescriptorOwner(buf, &owner, &def) && owner &&
              IsWellKnownSid(owner, WinLocalSystemSid));
        LocalFree(sd);
        CHECK(a && StartServiceW(a, 0, NULL) && wait_state(a, SERVICE_RUNNING) == SERVICE_RUNNING);   /* a SYSTEM service the user may not stop */
        /* a standard service's descriptor is stored too (privacy tools harden Schedule, BITS, wuauserv; bug: the
         * administrator's SetServiceObjectSecurity failed with ERROR_ACCESS_DENIED): users may only query its status */
        SC_HANDLE t = scm ? OpenServiceW(scm, L"Schedule", READ_CONTROL | WRITE_DAC) : NULL;
        WCHAR *str = NULL;
        sd = NULL;
        CHECK(t && ConvertStringSecurityDescriptorToSecurityDescriptorW(SCHED_HARD, SDDL_REVISION_1, &sd, NULL) && SetServiceObjectSecurity(t, DACL_SECURITY_INFORMATION, sd));
        CHECK(t && QueryServiceObjectSecurity(t, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) &&
              ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL) && str && !wcscmp(str, SCHED_HARD));
        if (str && wcscmp(str, SCHED_HARD)) printf("Schedule's descriptor: %ls\n", str);
        if (str) LocalFree(str);
        if (sd) LocalFree(sd);
        if (t) CloseServiceHandle(t);
        if (a) CloseServiceHandle(a);
        if (b) CloseServiceHandle(b);
        if (scm) CloseServiceHandle(scm);
        DeleteFileA(marker);
        if (!fails) printf("SERVICES UAC SETUP OK\n");
        return fails != 0;
    }
    if (!strcmp(m, "uac-cleanup")) {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        CHECK(scm != NULL);
        SC_HANDLE t = scm ? OpenServiceW(scm, L"Schedule", WRITE_DAC) : NULL;
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(t && ConvertStringSecurityDescriptorToSecurityDescriptorW(SCHED_DEFAULT, SDDL_REVISION_1, &sd, NULL) && SetServiceObjectSecurity(t, DACL_SECURITY_INFORMATION, sd));
        if (sd) LocalFree(sd);
        if (t) CloseServiceHandle(t);
        if (scm) { remove_svc(scm, NAME); remove_svc(scm, NAME2); CloseServiceHandle(scm); }
        DeleteFileA(marker);
        return fails != 0;
    }
    /* uac-user */
    CHECK(!IsUserAnAdmin());
    SetLastError(0xdeadbeef); CHECK(OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(OpenSCManagerW(NULL, NULL, GENERIC_WRITE) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SC_HANDLE r = OpenSCManagerW(NULL, NULL, GENERIC_READ);
    CHECK(r != NULL);
    if (r) CloseServiceHandle(r);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, MAXIMUM_ALLOWED);
    CHECK(scm != NULL);
    if (!scm) return 1;
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    SetLastError(0xdeadbeef); CHECK(!CreateServiceW(scm, L"TitaniaTestSvcUser", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                                     self, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    /* the default descriptor: no start, stop, change, delete, descriptor changes */
    static const DWORD denied[] = { SERVICE_START, SERVICE_STOP, SERVICE_PAUSE_CONTINUE, SERVICE_CHANGE_CONFIG, DELETE, WRITE_DAC, WRITE_OWNER,
                                    SERVICE_ALL_ACCESS, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL, SERVICE_QUERY_STATUS | SERVICE_START };
    for (unsigned i = 0; i < sizeof denied / sizeof *denied; i++) {
        SetLastError(0xdeadbeef);
        SC_HANDLE h = OpenServiceW(scm, NAME, denied[i]);
        if (h || GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL OpenService(%#lx) as a user: %p, error %lu\n", denied[i], (void *)h, GetLastError()); fails++; }
        if (h) CloseServiceHandle(h);
    }
    SC_HANDLE h = OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_INTERROGATE | SERVICE_USER_DEFINED_CONTROL | SERVICE_ENUMERATE_DEPENDENTS | READ_CONTROL);
    CHECK(h != NULL);
    if (h) CloseServiceHandle(h);
    h = OpenServiceW(scm, NAME, GENERIC_READ);
    CHECK(h != NULL);
    if (h) CloseServiceHandle(h);
    h = OpenServiceW(scm, NAME, MAXIMUM_ALLOWED);
    CHECK(h != NULL);
    if (h) {
        SERVICE_STATUS st; BYTE buf[2048]; DWORD need;
        CHECK(QueryServiceStatus(h, &st) && st.dwCurrentState == SERVICE_RUNNING);
        CHECK(QueryServiceConfigW(h, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, &need));
        CHECK(QueryServiceObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        SetLastError(0xdeadbeef); CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!ControlService(h, SERVICE_CONTROL_STOP, &st) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(ControlService(h, SERVICE_CONTROL_INTERROGATE, &st) && st.dwCurrentState == SERVICE_RUNNING);   /* the right */
        SetLastError(0xdeadbeef); CHECK(!ControlService(h, SERVICE_CONTROL_PARAMCHANGE, &st) && GetLastError() == ERROR_ACCESS_DENIED);   /* no PAUSE_CONTINUE */
        SetLastError(0xdeadbeef); CHECK(!ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!DeleteService(h) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!SetServiceObjectSecurity(h, DACL_SECURITY_INFORMATION, buf) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseServiceHandle(h);
    }
    /* no control code stops it with a SERVICE_QUERY_STATUS handle: the ones a right allows need that right, the
     * ones only the SCM sends (SHUTDOWN, PRESHUTDOWN, 11..127, above 255) are ERROR_INVALID_PARAMETER (H1: SHUTDOWN
     * and PRESHUTDOWN went through without any right) */
    h = OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS);
    CHECK(h != NULL);
    for (DWORD code = 0; h && code <= 300; code++) {
        SERVICE_STATUS st;
        DWORD want = code == 1 || code == 2 || code == 3 || code == 4 || (code >= 6 && code <= 10) || (code >= 128 && code <= 255) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;
        SetLastError(0xdeadbeef);
        if (ControlService(h, code, &st) || GetLastError() != want) { printf("FAIL ControlService(%lu) as a user: error %lu, not %lu\n", code, GetLastError(), want); fails++; }
    }
    SERVICE_STATUS st0;
    CHECK(h && QueryServiceStatus(h, &st0) && st0.dwCurrentState == SERVICE_RUNNING);
    if (h) CloseServiceHandle(h);
    /* a SYSTEM service of Windows' own */
    SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, L"Schedule", SERVICE_START) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, L"Schedule", SERVICE_STOP) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    h = OpenServiceW(scm, L"Schedule", SERVICE_QUERY_STATUS);
    CHECK(h != NULL);
    if (h) CloseServiceHandle(h);
    SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, L"Schedule", SERVICE_QUERY_CONFIG) == NULL && GetLastError() == ERROR_ACCESS_DENIED);   /* uac-setup's SCHED_HARD */
    /* NAME2's descriptor lets users start and stop it; it runs elevated (the service's token), not with ours */
    h = OpenServiceW(scm, NAME2, SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    CHECK(h != NULL);
    SetLastError(0xdeadbeef); CHECK(OpenServiceW(scm, NAME2, DELETE) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    if (h) {
        SERVICE_STATUS st;
        CHECK(StartServiceW(h, 0, NULL) && wait_state(h, SERVICE_RUNNING) == SERVICE_RUNNING);
        CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st) && wait_state(h, SERVICE_STOPPED) == SERVICE_STOPPED);
        CHECK(count_lines("argv0=TitaniaTestSvc2 argv1= admin=1") == 1);
        CloseServiceHandle(h);
    }
    CloseServiceHandle(scm);
    if (!fails) printf("SERVICES UAC OK\n");
    return fails != 0;
}

/* COM reads a class's LocalService from HKLM only: a class an unelevated program registers in HKCU does not start
 * the service it names (review 162 M2: activation started any installed service, without SERVICE_START) */
static void test_hkcu_local_service(SC_HANDLE svc)
{
    static const GUID clsid = { 0x5a1e7c62, 0x1620, 0x4c13, { 0x9a, 0x62, 0x16, 0x20, 0x00, 0x00, 0x01, 0x62 } };
    const WCHAR *ck = L"Software\\Classes\\CLSID\\{5A1E7C62-1620-4C13-9A62-162000000162}";
    const WCHAR *ak = L"Software\\Classes\\AppID\\{5A1E7C62-1620-4C13-9A62-162000000163}";
    const WCHAR appid[] = L"{5A1E7C62-1620-4C13-9A62-162000000163}";
    CHECK(!RegSetKeyValueW(HKEY_CURRENT_USER, ck, L"AppID", REG_SZ, appid, sizeof appid));
    CHECK(!RegSetKeyValueW(HKEY_CURRENT_USER, ak, L"LocalService", REG_SZ, NAME, sizeof NAME));
    DeleteFileA(marker);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(FAILED(hr));
    if (u) u->lpVtbl->Release(u);
    CoUninitialize();
    SERVICE_STATUS st;
    CHECK(QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED);
    CHECK(GetFileAttributesA(marker) == INVALID_FILE_ATTRIBUTES);
    if (st.dwCurrentState != SERVICE_STOPPED) { ControlService(svc, SERVICE_CONTROL_STOP, &st); wait_state(svc, SERVICE_STOPPED); }
    RegDeleteTreeW(HKEY_CURRENT_USER, ck); RegDeleteTreeW(HKEY_CURRENT_USER, ak);
}

static DWORD WINAPI drain(void *p)
{
    char b[512]; DWORD n;
    while (ReadFile((HANDLE)p, b, sizeof b, &n, NULL) && n) {}
    return 0;
}
/* `sc start` (this program's start-svc mode: Titania has no sc.exe) with its output on a pipe: the reader sees EOF
 * when it exits, though the service runs on (bug: the service inherited the starter's fds 0-2 and kept the pipe
 * open; on Windows it gets services.exe's, none) */
static void test_sc_start_pipe(SC_HANDLE svc)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { printf("FAIL CreatePipe %lu\n", GetLastError()); fails++; return; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = si.hStdError = wr;
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" start-svc", self);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    CloseHandle(wr);
    HANDLE t = CreateThread(NULL, 0, drain, rd, 0, NULL);
    if (ok) { CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    CHECK(wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    if (WaitForSingleObject(t, 10000) != WAIT_OBJECT_0) { printf("FAIL no EOF on sc start's output while the service runs\n"); fails++; }
    SERVICE_STATUS st;
    CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st) && wait_state(svc, SERVICE_STOPPED) == SERVICE_STOPPED);
    WaitForSingleObject(t, 10000);
    CloseHandle(t); CloseHandle(rd);
    DeleteFileA(marker);
}
/* ---- SERVICE_KERNEL_DRIVER & SERVICE_FILE_SYSTEM_DRIVER parity (topic 524) ---- */
static BOOL write_raw_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (!len || (WriteFile(f, data, len, &wr, NULL) && wr == len));
    CloseHandle(f);
    return ok;
}
static BOOL write_minimal_pe(const WCHAR *path, WORD machine, WORD opt_magic, WORD opt_size, DWORD total_size)
{
    BYTE buf[512];
    if (total_size > sizeof buf || total_size < 0x40) return FALSE;
    memset(buf, 0, sizeof buf);
    buf[0] = 'M'; buf[1] = 'Z';
    DWORD pe_off = 0x40;
    memcpy(buf + 0x3C, &pe_off, 4);
    if (total_size >= pe_off + 4) memcpy(buf + pe_off, "PE\0\0", 4);
    if (total_size >= pe_off + 6) memcpy(buf + pe_off + 4, &machine, 2);
    if (total_size >= pe_off + 22) memcpy(buf + pe_off + 20, &opt_size, 2);
    if (total_size >= pe_off + 26) memcpy(buf + pe_off + 24, &opt_magic, 2);
    return write_raw_file(path, buf, total_size);
}
static void cleanup_drv(SC_HANDLE scm, const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, DELETE);
    if (h) { DeleteService(h); CloseServiceHandle(h); }
}
static void test_kernel_driver(SC_HANDLE scm)
{
    const WCHAR *DRV = L"TitaniaTestDrv524";
    const WCHAR *FSDRV = L"TitaniaTestFsDrv524";
    const WCHAR *W2D = L"TitaniaTestW2D524";
    cleanup_drv(scm, DRV); cleanup_drv(scm, FSDRV); cleanup_drv(scm, W2D);

    /* 1. CreateService validation: BOOT/SYSTEM start only for drivers; INTERACTIVE invalid for drivers; invalid type/start/err; blank quoted binary */
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_BOOT_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_SYSTEM_START, SERVICE_ERROR_NORMAL, L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER | SERVICE_INTERACTIVE_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.sys", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, 0, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\x.sys", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, 5, SERVICE_ERROR_NORMAL, L"C:\\x.sys", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, 4, L"C:\\x.sys", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateServiceW(scm, DRV, NULL, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"\"   \"", NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);

    /* Prepare temp files for StartService validation */
    WCHAR tmp[MAX_PATH], missing_file[MAX_PATH], bad_pe[MAX_PATH], trunc_pe[MAX_PATH], x86_pe[MAX_PATH], x64_pe[MAX_PATH], quoted_x64[MAX_PATH + 8];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(missing_file, MAX_PATH, L"%lst524_missing.sys", tmp);
    swprintf(bad_pe, MAX_PATH, L"%lst524_bad.sys", tmp);
    swprintf(trunc_pe, MAX_PATH, L"%lst524_trunc.sys", tmp);
    swprintf(x86_pe, MAX_PATH, L"%lst524_x86.sys", tmp);
    swprintf(x64_pe, MAX_PATH, L"%lst524_x64.sys", tmp);
    swprintf(quoted_x64, MAX_PATH + 8, L"\" %ls \"", x64_pe);
    DeleteFileW(missing_file);
    CHECK(write_raw_file(bad_pe, "not a pe driver", 15));
    CHECK(write_minimal_pe(trunc_pe, 0x8664, 0x020B, 0xF0, 0x40 + 26));
    CHECK(write_minimal_pe(x86_pe, 0x014C, 0x010B, 0xE0, 0x40 + 24 + 0xE0));
    CHECK(write_minimal_pe(x64_pe, 0x8664, 0x020B, 0xF0, 0x40 + 24 + 0xF0));

    /* 2. Create SERVICE_KERNEL_DRIVER with C:\Windows\... path -> canonicalized to \SystemRoot\..., ObjectName absent / "" */
    SC_HANDLE drv = CreateServiceW(scm, DRV, L"Test Kernel Driver", SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                   SERVICE_SYSTEM_START, SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\drivers\\t524_none.sys",
                                   NULL, NULL, NULL, NULL, NULL);
    CHECK(drv != NULL);
    BYTE qbuf[2048]; DWORD qneed = 0;
    CHECK(drv && QueryServiceConfigW(drv, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof qbuf, &qneed));
    QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)qbuf;
    CHECK(qc->dwServiceType == SERVICE_KERNEL_DRIVER && qc->dwStartType == SERVICE_SYSTEM_START);
    CHECK(!_wcsicmp(qc->lpBinaryPathName, L"\\SystemRoot\\System32\\drivers\\t524_none.sys"));
    CHECK(qc->lpServiceStartName && qc->lpServiceStartName[0] == 0);   /* drivers do NOT default to LocalSystem */
    HKEY rk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TitaniaTestDrv524", 0, KEY_READ, &rk) == 0);
    if (rk) {
        WCHAR rval[260]; DWORD rsz = sizeof rval, rty = 0;
        CHECK(RegQueryValueExW(rk, L"ImagePath", NULL, &rty, (BYTE *)rval, &rsz) == 0 && !_wcsicmp(rval, L"\\SystemRoot\\System32\\drivers\\t524_none.sys"));
        rsz = sizeof rval;
        CHECK(RegQueryValueExW(rk, L"ObjectName", NULL, &rty, (BYTE *)rval, &rsz) == ERROR_FILE_NOT_FOUND);
        RegCloseKey(rk);
    }

    /* 3. EnumServicesStatusExW: SERVICE_DRIVER lists it, SERVICE_WIN32 does not */
    SC_HANDLE fsdrv = CreateServiceW(scm, FSDRV, L"Test FS Driver", SERVICE_ALL_ACCESS, SERVICE_FILE_SYSTEM_DRIVER,
                                     SERVICE_BOOT_START, SERVICE_ERROR_NORMAL, x64_pe, NULL, NULL, NULL, NULL, NULL);
    CHECK(fsdrv != NULL);
    {
        DWORD need = 0, cnt = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, NULL, NULL);
        BYTE *eb = need ? (BYTE *)malloc(need) : NULL;
        int seen_drv = 0, seen_fs = 0;
        if (eb && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, eb, need, &need, &cnt, NULL, NULL)) {
            ENUM_SERVICE_STATUS_PROCESSW *es = (ENUM_SERVICE_STATUS_PROCESSW *)eb;
            for (DWORD i = 0; i < cnt; i++) {
                if (!wcscmp(es[i].lpServiceName, DRV)) seen_drv++;
                if (!wcscmp(es[i].lpServiceName, FSDRV)) seen_fs++;
            }
        }
        CHECK(seen_drv == 1 && seen_fs == 1);
        free(eb);
        need = 0; cnt = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, NULL, NULL);
        eb = need ? (BYTE *)malloc(need) : NULL;
        seen_drv = 0;
        if (eb && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, eb, need, &need, &cnt, NULL, NULL)) {
            ENUM_SERVICE_STATUS_PROCESSW *es = (ENUM_SERVICE_STATUS_PROCESSW *)eb;
            for (DWORD i = 0; i < cnt; i++) if (!wcscmp(es[i].lpServiceName, DRV)) seen_drv++;
        }
        CHECK(seen_drv == 0);
        free(eb);
    }

    /* 4. StartServiceW error parity */
    /* 4a. SERVICE_DISABLED checked before file existence */
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_SERVICE_DISABLED);
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL));

    /* 4b. Missing parent directory -> ERROR_PATH_NOT_FOUND */
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"C:\\no_such_dir_524\\drv.sys", NULL, NULL, NULL, NULL, NULL, NULL));
    CHECK(QueryServiceConfigW(drv, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof qbuf, &qneed) && !_wcsicmp(qc->lpBinaryPathName, L"\\??\\C:\\no_such_dir_524\\drv.sys"));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);

    /* 4c. Unmapped NT paths must return ERROR_PATH_NOT_FOUND (never fall back to host CWD or C:\Device\...) */
    const WCHAR *unmapped[] = {
        L"\\??\\PhysicalDrive0", L"\\??\\", L"\\??\\GLOBALROOT\\Device\\Null", L"\\Device\\Null",
        L"\\??\\Volume{00000000-0000-0000-0000-000000000000}\\foo.sys",
        L"\\Device\\HarddiskVolume999\\foo.sys", L"\\Device\\HarddiskVolumeABC\\foo.sys"
    };
    for (unsigned i = 0; i < sizeof unmapped / sizeof *unmapped; i++) {
        CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, unmapped[i], NULL, NULL, NULL, NULL, NULL, NULL));
        SetLastError(0xdeadbeef);
        CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);
    }

    /* 4d. Missing file in existing directory -> ERROR_FILE_NOT_FOUND (also check empty L"" in ChangeServiceConfig keeps binary) */
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, missing_file, NULL, NULL, NULL, NULL, NULL, NULL));
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"", NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* 4e. Corrupt / truncated / wrong-arch (32-bit x86) PE -> ERROR_BAD_EXE_FORMAT */
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, bad_pe, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_BAD_EXE_FORMAT);
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, trunc_pe, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_BAD_EXE_FORMAT);
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, x86_pe, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_BAD_EXE_FORMAT);

#ifndef ERROR_DRIVER_BLOCKED
#define ERROR_DRIVER_BLOCKED 1275
#endif

    /* 4f. Valid native x64 PE32+ driver -> honest ERROR_DRIVER_BLOCKED (quoted DOS path, \??\ path, .. + trailing dot normalization) */
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, quoted_x64, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED);
    /* SERVICE_FILE_SYSTEM_DRIVER with valid x64 PE -> ERROR_DRIVER_BLOCKED too */
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(fsdrv, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED);

    /* DOS ".." and trailing-dot canonicalization */
    WCHAR dot_x64[MAX_PATH + 32];
    swprintf(dot_x64, MAX_PATH + 32, L"%lssub_524\\..\\t524_x64.sys.", tmp);
    CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, dot_x64, NULL, NULL, NULL, NULL, NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED);

    /* \SystemRoot\ and relative System32\drivers\ resolution (using Sysnative on i386 so the file lands in real System32\drivers) */
    WCHAR sys_drv_dir[MAX_PATH], sys_drv_file[MAX_PATH];
#ifdef _WIN64
    wcscpy(sys_drv_dir, L"C:\\windows\\system32\\drivers");
#else
    wcscpy(sys_drv_dir, L"C:\\windows\\sysnative\\drivers");
#endif
    CreateDirectoryW(sys_drv_dir, NULL);
    swprintf(sys_drv_file, MAX_PATH, L"%ls\\t524_sys.sys", sys_drv_dir);
    if (write_minimal_pe(sys_drv_file, 0x8664, 0x020B, 0xF0, 0x40 + 24 + 0xF0)) {
        /* Native 64-bit SCM has no Sysnative alias on either x64 or i386 WOW64 */
        CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"C:\\Windows\\Sysnative\\drivers\\t524_sys.sys", NULL, NULL, NULL, NULL, NULL, NULL));
        SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);

        CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"%SystemRoot%\\System32\\drivers\\t524_sys.sys", NULL, NULL, NULL, NULL, NULL, NULL));
        CHECK(QueryServiceConfigW(drv, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof qbuf, &qneed) && !_wcsicmp(qc->lpBinaryPathName, L"\\SystemRoot\\System32\\drivers\\t524_sys.sys"));
        SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED);

        CHECK(ChangeServiceConfigW(drv, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"System32\\drivers\\t524_sys.sys", NULL, NULL, NULL, NULL, NULL, NULL));
        SetLastError(0xdeadbeef); CHECK(!StartServiceW(drv, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED);
        DeleteFileW(sys_drv_file);
    }

    /* 5. Status & ControlService parity after failed StartService */
    SERVICE_STATUS dst = { 0 };
    SERVICE_STATUS_PROCESS dsp = { 0 }; DWORD dspn = 0;
    CHECK(QueryServiceStatus(drv, &dst) && dst.dwServiceType == SERVICE_KERNEL_DRIVER &&
          dst.dwCurrentState == SERVICE_STOPPED && dst.dwWin32ExitCode == ERROR_DRIVER_BLOCKED);
    CHECK(QueryServiceStatusEx(drv, SC_STATUS_PROCESS_INFO, (BYTE *)&dsp, sizeof dsp, &dspn) &&
          dsp.dwServiceType == SERVICE_KERNEL_DRIVER && dsp.dwCurrentState == SERVICE_STOPPED && dsp.dwProcessId == 0);
    SetLastError(0xdeadbeef);
    CHECK(!ControlService(drv, SERVICE_CONTROL_STOP, &dst) && GetLastError() == ERROR_SERVICE_NOT_ACTIVE);

    /* 6. ChangeServiceConfig switching Win32 -> driver re-canonicalizes binary and clears stale ObjectName */
    SC_HANDLE w2d = CreateServiceW(scm, W2D, L"W2D", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, x64_pe, NULL, NULL, NULL, NULL, NULL);
    CHECK(w2d != NULL);
    if (w2d) {
        CHECK(ChangeServiceConfigW(w2d, SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
        CHECK(QueryServiceConfigW(w2d, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof qbuf, &qneed));
        CHECK(qc->dwServiceType == SERVICE_KERNEL_DRIVER && !wcsncmp(qc->lpBinaryPathName, L"\\??\\", 4) && qc->lpServiceStartName[0] == 0);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TitaniaTestW2D524", 0, KEY_READ, &rk) == 0) {
            WCHAR rval[64]; DWORD rsz = sizeof rval, rty = 0;
            CHECK(RegQueryValueExW(rk, L"ObjectName", NULL, &rty, (BYTE *)rval, &rsz) == ERROR_FILE_NOT_FOUND);
            RegCloseKey(rk);
        }
        CHECK(DeleteService(w2d));
        CloseServiceHandle(w2d);
    }

    /* 7. DeleteService parity */
    CHECK(DeleteService(drv));
    SetLastError(0xdeadbeef); CHECK(!DeleteService(drv) && GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE);
    CloseServiceHandle(drv);
    CHECK(DeleteService(fsdrv));
    CloseServiceHandle(fsdrv);
    DeleteFileW(bad_pe); DeleteFileW(trunc_pe); DeleteFileW(x86_pe); DeleteFileW(x64_pe);
}

/* ---- coremessaging!ServiceMain under the SCM: RUNNING, then STOPPED on SERVICE_CONTROL_STOP, and the dispatcher
 * returns (a STOP that never reports STOPPED would leave the service process looping forever) ---- */
#define NAME_CM L"TitaniaTestSvcCm"
static void WINAPI cm_main(DWORD argc, WCHAR **argv)
{
    HMODULE m = LoadLibraryW(L"coremessaging.dll");
    LPSERVICE_MAIN_FUNCTIONW fn = m ? (LPSERVICE_MAIN_FUNCTIONW)(void *)GetProcAddress(m, "ServiceMain") : NULL;
    if (!fn) ExitProcess(3);   /* no export: fail visibly instead of a service that never reports */
    fn(argc, argv);
}
static void test_coremessaging_service(SC_HANDLE scm)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" cmsvc", self);
    remove_svc(scm, NAME_CM);   /* left over from an earlier run */
    SC_HANDLE svc = CreateServiceW(scm, NAME_CM, NAME_CM, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL);
    if (!svc) return;
    SERVICE_STATUS_PROCESS sp = { 0 }; SERVICE_STATUS st; DWORD n, code = 0xdeadbeef;
    CHECK(StartServiceW(svc, 0, NULL));
    CHECK(wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &n) && sp.dwProcessId &&
          sp.dwControlsAccepted == (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN));
    HANDLE ph = sp.dwProcessId ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, sp.dwProcessId) : NULL;
    CHECK(ph != NULL);
    CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st));
    CHECK(wait_state(svc, SERVICE_STOPPED) == SERVICE_STOPPED);
    /* StartServiceCtrlDispatcherW returned TRUE: the process ends with 0 */
    CHECK(ph && WaitForSingleObject(ph, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(ph, &code) && code == 0);
    if (ph) CloseHandle(ph);
    CHECK(DeleteService(svc));
    CloseServiceHandle(svc);
}

/* ---- SERVICE_AUTO_START at a session's boot (run_tests.sh, a fresh prefix): "autoinstall" installs them, then (its
 * session over; its svchost.exe started nothing: TITANIA_NO_AUTOSTART_SERVICES=1) "autocheck" finds the right ones
 * running without any StartService and stops them; "autoagain", a later session of the same boot, finds them stopped. A before B (B depends on A); C and D
 * depend on each other (a cycle: neither starts, nothing hangs; the API refuses one with ERROR_CIRCULAR_DEPENDENCY, so
 * run_tests.sh edits C's stored configuration, as one an older Titania accepted); Z, last in the pass, shows it went past them;
 * not started: a delayed one (120 s later), a demand-start one, an svchost.exe image (no ServiceDll host), a missing
 * image (tried, fails). */
#define AUTO_A L"TitaniaAutoA"
#define AUTO_B L"TitaniaAutoB"
static const WCHAR *const auto_never[] = { L"TitaniaAutoC", L"TitaniaAutoD", L"TitaniaAutoM", L"TitaniaAutoN", L"TitaniaAutoS", L"TitaniaAutoX" };
static const WCHAR *const auto_run[] = { AUTO_A, AUTO_B, L"TitaniaAutoZ" };
static void WINAPI auto_main(DWORD argc, WCHAR **argv)
{
    sh = RegisterServiceCtrlHandlerExW(argc ? argv[0] : L"", handler, NULL);
    stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (argc && !_wcsicmp(argv[0], AUTO_B)) {   /* its dependency already runs */
        SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), a = m ? OpenServiceW(m, AUTO_A, SERVICE_QUERY_STATUS) : NULL;
        SERVICE_STATUS st = { 0 };
        BOOL ok = a && QueryServiceStatus(a, &st) && st.dwCurrentState == SERVICE_RUNNING;
        if (a) CloseServiceHandle(a);
        if (m) CloseServiceHandle(m);
        if (!ok) { ss.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR; ss.dwServiceSpecificExitCode = 1; report(SERVICE_STOPPED); return; }
    }
    report(SERVICE_RUNNING);
    WaitForSingleObject(stop_ev, INFINITE);
    report(SERVICE_STOPPED);
}
static void auto_install(SC_HANDLE scm, const WCHAR *name, const WCHAR *image, DWORD start, const WCHAR *deps)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    if (!image) { GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(cmd, MAX_PATH + 32, L"\"%ls\" autosvc", self); image = cmd; }
    SC_HANDLE h = CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, start, SERVICE_ERROR_NORMAL, image, NULL, NULL, deps, NULL, NULL);
    CHECK(h != NULL);
    if (h && !wcscmp(name, L"TitaniaAutoX")) { SERVICE_DELAYED_AUTO_START_INFO d = { TRUE }; CHECK(ChangeServiceConfig2W(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &d)); }
    if (h) CloseServiceHandle(h);
}
static int autostart_mode(int check)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), h;
    CHECK(scm != NULL);
    if (!scm) return 1;
    SERVICE_STATUS_PROCESS sp; DWORD need;
    if (!check) {
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(cmd, MAX_PATH + 32, L"\"%ls\" autosvc", self);
        auto_install(scm, AUTO_B, NULL, SERVICE_AUTO_START, AUTO_A L"\0");   /* (installed before its dependency) */
        SetLastError(0xdeadbeef);   /* A depending on B: a cycle */
        CHECK(!CreateServiceW(scm, AUTO_A, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL,
                              AUTO_B L"\0", NULL, NULL) && GetLastError() == ERROR_CIRCULAR_DEPENDENCY);
        auto_install(scm, AUTO_A, NULL, SERVICE_AUTO_START, NULL);
        auto_install(scm, L"TitaniaAutoC", NULL, SERVICE_AUTO_START, NULL);
        auto_install(scm, L"TitaniaAutoD", NULL, SERVICE_AUTO_START, L"TitaniaAutoC\0");
        h = OpenServiceW(scm, L"TitaniaAutoC", SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
        BYTE buf[4096]; QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)buf;
        SetLastError(0xdeadbeef);   /* C depending on D, which depends on C; refused, nothing changed */
        CHECK(h && !ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, L"+Group\0TitaniaAutoD\0", NULL, NULL, NULL) &&
              GetLastError() == ERROR_CIRCULAR_DEPENDENCY);
        CHECK(h && QueryServiceConfigW(h, qc, sizeof buf, &need) && qc->dwStartType == SERVICE_AUTO_START && !qc->lpDependencies[0]);
        if (h) CloseServiceHandle(h);
        auto_install(scm, L"TitaniaAutoM", L"C:\\no\\such\\service.exe", SERVICE_AUTO_START, NULL);
        auto_install(scm, L"TitaniaAutoN", NULL, SERVICE_DEMAND_START, NULL);
        auto_install(scm, L"TitaniaAutoS", L"C:\\Windows\\System32\\svchost.exe -k netsvcs -p", SERVICE_AUTO_START, NULL);
        auto_install(scm, L"TitaniaAutoX", NULL, SERVICE_AUTO_START, NULL);
        auto_install(scm, L"TitaniaAutoZ", NULL, SERVICE_AUTO_START, NULL);
        CloseServiceHandle(scm);
        if (!fails) printf("SERVICES AUTOINSTALL OK\n");
        return fails != 0;
    }
    if (check == 2) {   /* a later session of the same boot: the ones stopped stay stopped (bug: started at every session) */
        Sleep(3000);
        for (int i = 0; i < 3; i++) {
            h = OpenServiceW(scm, auto_run[i], SERVICE_QUERY_STATUS);
            SERVICE_STATUS st = { 0 };
            CHECK(h && QueryServiceStatus(h, &st) && st.dwCurrentState == SERVICE_STOPPED);
            if (st.dwCurrentState != SERVICE_STOPPED) printf("  %ls: state %lu\n", auto_run[i], st.dwCurrentState);
            if (h) CloseServiceHandle(h);
        }
        for (int i = 0; i < 3; i++) remove_svc(scm, auto_run[i]);
        for (size_t i = 0; i < sizeof auto_never / sizeof *auto_never; i++) remove_svc(scm, auto_never[i]);
        CloseServiceHandle(scm);
        if (!fails) printf("SERVICES AUTOAGAIN OK\n");
        return fails != 0;
    }
    for (int i = 0; i < 3; i++) {   /* no StartService: the svchost.exe this process's start brought up starts them */
        h = OpenServiceW(scm, auto_run[i], SERVICE_QUERY_STATUS);
        DWORD s = 0;
        for (int t = 0; h && t < 3 && (s = wait_state(h, SERVICE_RUNNING)) != SERVICE_RUNNING; t++) {}   /* (up to 30 s) */
        CHECK(s == SERVICE_RUNNING);
        if (s != SERVICE_RUNNING) printf("  %ls: state %lu\n", auto_run[i], s);
        CHECK(h && QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need) && sp.dwProcessId);
        if (h) CloseServiceHandle(h);
    }
    for (size_t i = 0; i < sizeof auto_never / sizeof *auto_never; i++) {
        h = OpenServiceW(scm, auto_never[i], SERVICE_QUERY_STATUS);
        SERVICE_STATUS st = { 0 };
        CHECK(h && QueryServiceStatus(h, &st) && st.dwCurrentState == SERVICE_STOPPED);
        if (st.dwCurrentState != SERVICE_STOPPED) printf("  %ls: state %lu\n", auto_never[i], st.dwCurrentState);
        if (h) CloseServiceHandle(h);
    }
    for (int i = 0; i < 3; i++) {   /* stopped, as by the user or by themselves */
        h = OpenServiceW(scm, auto_run[i], SERVICE_STOP | SERVICE_QUERY_STATUS);
        SERVICE_STATUS st;
        CHECK(h && ControlService(h, SERVICE_CONTROL_STOP, &st) && wait_state(h, SERVICE_STOPPED) == SERVICE_STOPPED);
        if (h) CloseServiceHandle(h);
    }
    CloseServiceHandle(scm);
    if (!fails) printf("SERVICES AUTOCHECK OK\n");
    return fails != 0;
}

static HANDLE start_snap;   /* the processes before any service call (main) */
static int svchost_listed(HANDLE snap, DWORD pid)
{
    PROCESSENTRY32W pe = { sizeof pe };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == pid && !_wcsicmp(pe.szExeFile, L"svchost.exe")) return 1;
    return 0;
}
/* the running standard services report the PID of a real process, the shared svchost.exe: listed by Toolhelp as
 * services.exe's child, opened, its image \svchost.exe (bug: invented PIDs, 900 + 4n, that no process had) */
static void test_service_pids(SC_HANDLE scm)
{
    DWORD need = 0, cnt = 0, checked = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, NULL, 0, &need, &cnt, NULL, NULL);
    ENUM_SERVICE_STATUS_PROCESSW *e = (ENUM_SERVICE_STATUS_PROCESSW *)malloc(need);
    CHECK(e && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, (BYTE *)e, need, &need, &cnt, NULL, NULL));
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    DWORD scm_pid = 0;   /* system32's (titania32: SysWOW64's) services.exe (this test's own program and its service have that name too) */
    PROCESSENTRY32W se = { sizeof se };
    for (BOOL ok = Process32FirstW(snap, &se); ok; ok = Process32NextW(snap, &se)) {
        if (_wcsicmp(se.szExeFile, L"services.exe")) continue;
        HANDLE sh = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, se.th32ProcessID);
        WCHAR si[MAX_PATH]; DWORD sl = MAX_PATH;
        if (sh && QueryFullProcessImageNameW(sh, 0, si, &sl) &&
            (!_wcsicmp(si, L"C:\\windows\\system32\\services.exe") || !_wcsicmp(si, L"C:\\windows\\SysWOW64\\services.exe"))) scm_pid = se.th32ProcessID;
        if (sh) CloseHandle(sh);
    }
    CHECK(scm_pid != 0);
    for (DWORD i = 0; e && i < cnt; i++) {
        DWORD pid = e[i].ServiceStatusProcess.dwProcessId;
        PROCESSENTRY32W pe = { sizeof pe }; int listed = 0;
        for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
            if (pe.th32ProcessID == pid && !_wcsicmp(pe.szExeFile, L"svchost.exe")) {
                listed++;
                /* services.exe's child, as on Windows, never ours (rev-829: listed as the child of the program that queried first) */
                if (pe.th32ParentProcessID != scm_pid) { printf("FAIL service %ls: svchost.exe parent %lu (ours %lu), want services.exe %lu\n", e[i].lpServiceName, pe.th32ParentProcessID, GetCurrentProcessId(), scm_pid); fails++; }
            }
        HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        WCHAR img[MAX_PATH]; DWORD il = MAX_PATH;
        BOOL named = ph && QueryFullProcessImageNameW(ph, 0, img, &il) && il > 12 && !_wcsicmp(img + il - 12, L"\\svchost.exe");
        if (!pid || listed != 1 || !named) { printf("FAIL service %ls: pid %lu listed %d image %d\n", e[i].lpServiceName, pid, listed, named); fails++; }
        if (ph) CloseHandle(ph);
        checked++;
    }
    CloseHandle(snap);
    CHECK(checked > 0);
    SC_HANDLE ev = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
    SERVICE_STATUS_PROCESS sp; DWORD n;
    CHECK(ev && QueryServiceStatusEx(ev, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &n) && sp.dwCurrentState == SERVICE_RUNNING &&
          sp.dwProcessId && sp.dwProcessId != GetCurrentProcessId());
    for (DWORD i = 0; e && i < cnt; i++)
        if (!_wcsicmp(e[i].lpServiceName, L"EventLog")) CHECK(e[i].ServiceStatusProcess.dwProcessId == sp.dwProcessId);
    if (ev) CloseServiceHandle(ev);
    free(e);
    /* its svchost.exe was listed before this program asked for any service: up from the start, as on Windows (bug: the
     * first query started it mid-run, with a CreateTime older than the lists it was missing from; AION 2's NCGuard) */
    CHECK(svchost_listed(start_snap, sp.dwProcessId));   /* (reliably so only in a fresh prefix: "hoststart") */
    CloseHandle(start_snap);
}

int main(int argc, char **argv)
{
    GetTempPathA(MAX_PATH, marker); strcat(marker, "titania-svc-test.txt");
    if (argc > 1 && !strcmp(argv[1], "service")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)NAME, service_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "hoststart")) {   /* run_tests.sh, in a fresh prefix: no host left by an earlier process */
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), ev = m ? OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS) : NULL;
        SERVICE_STATUS_PROCESS sp = { 0 }; DWORD n;
        BOOL ok = snap != INVALID_HANDLE_VALUE && ev && QueryServiceStatusEx(ev, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &n) &&
                  sp.dwProcessId && svchost_listed(snap, sp.dwProcessId);
        printf(ok ? "SERVICES HOSTSTART OK\n" : "FAIL: EventLog's svchost.exe (pid %lu) was not running when the program started\n", sp.dwProcessId);
        if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
        if (ev) CloseServiceHandle(ev);
        if (m) CloseServiceHandle(m);
        return !ok;
    }
    if (argc > 1 && !strcmp(argv[1], "autosvc")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)L"", auto_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "autoinstall")) return autostart_mode(0);
    if (argc > 1 && !strcmp(argv[1], "autocheck")) return autostart_mode(1);
    if (argc > 1 && !strcmp(argv[1], "autoagain")) return autostart_mode(2);
    if (argc > 1 && !strcmp(argv[1], "cmsvc")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)NAME_CM, cm_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (argc > 2 && !strcmp(argv[1], "peer")) return peer_mode(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "cross")) return cross_mode(argv[2]);
    if (argc > 1 && !strncmp(argv[1], "uac-", 4)) return uac_mode(argv[1]);
    if (argc > 1 && !strcmp(argv[1], "install-svc")) {   /* tests/lutris_tool.sh: an installed service, running until stopped or killed */
        SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), h;
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" service", self);
        h = m ? CreateServiceW(m, NAME, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd,
                               NULL, NULL, NULL, NULL, NULL) : NULL;
        if (!h && m) h = OpenServiceW(m, NAME, SERVICE_ALL_ACCESS);
        BOOL ok = h && StartServiceW(h, 0, NULL) && wait_state(h, SERVICE_RUNNING) == SERVICE_RUNNING;
        printf("[SC] %s\n", ok ? "RUNNING" : "FAILED");
        return !ok;
    }
    if (argc > 1 && !strcmp(argv[1], "start-svc")) {   /* as `sc start NAME`: start it, report on stdout */
        SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), h = m ? OpenServiceW(m, NAME, SERVICE_START) : NULL;
        BOOL ok = h && StartServiceW(h, 0, NULL);
        printf("[SC] StartService %s %lu\n", ok ? "OK" : "FAILED", ok ? 0 : GetLastError());
        fflush(stdout);
        return !ok;
    }
    start_snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)NAME, service_main }, { NULL, NULL } };
    CHECK(!StartServiceCtrlDispatcherW(table) && GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);   /* not started by the SCM */

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL);
    SC_HANDLE old = OpenServiceW(scm, NAME, SERVICE_ALL_ACCESS);   /* left over from an earlier run */
    if (old) { SERVICE_STATUS st; ControlService(old, SERVICE_CONTROL_STOP, &st); DeleteService(old); CloseServiceHandle(old); }
    test_service_pids(scm);
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" service", self);
    SC_HANDLE svc = CreateServiceW(scm, NAME, L"Titania Test Service", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL);
    CHECK(CreateServiceW(scm, NAME, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd,
                         NULL, NULL, NULL, NULL, NULL) == NULL && GetLastError() == ERROR_SERVICE_EXISTS);
    /* the registry mirror */
    HKEY k; WCHAR img[MAX_PATH + 32]; DWORD il = sizeof img;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\" NAME, 0, KEY_READ, &k) == ERROR_SUCCESS);
    CHECK(RegQueryValueExW(k, L"ImagePath", NULL, NULL, (BYTE *)img, &il) == ERROR_SUCCESS && !wcscmp(img, cmd));
    RegCloseKey(k);
    BYTE cfgbuf[4096]; DWORD need;
    QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)cfgbuf;
    CHECK(QueryServiceConfigW(svc, qc, sizeof cfgbuf, &need) && qc->dwStartType == SERVICE_DEMAND_START && !wcscmp(qc->lpBinaryPathName, cmd) &&
          !wcscmp(qc->lpDisplayName, L"Titania Test Service"));
    /* the A functions take and return the ANSI code page (1252 for the runner's en-US) while the SCM keeps
     * UTF-8 (bugs: they passed their bytes on as UTF-8, so A and W disagreed for non-ASCII text, and
     * GetServiceDisplayNameW/GetServiceKeyNameW widened the UTF-8 bytes one by one) */
    if (GetACP() == 1252) {
        BYTE qb[512]; SERVICE_DESCRIPTIONA *qa = (SERVICE_DESCRIPTIONA *)qb; SERVICE_DESCRIPTIONW *qw = (SERVICE_DESCRIPTIONW *)qb;
        SERVICE_DESCRIPTIONA sa = { (char *)"Caf\xe9" };
        CHECK(ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &sa));
        CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, qb, sizeof qb, &need) && !wcscmp(qw->lpDescription, L"Caf\xe9"));
        CHECK(QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, qb, sizeof qb, &need) && !strcmp(qa->lpDescription, "Caf\xe9"));
        CHECK(ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, "Dienst \xe4"));
        WCHAR dw8[64]; char da8[64]; DWORD dl = 64;
        CHECK(GetServiceDisplayNameW(scm, NAME, dw8, &dl) && !wcscmp(dw8, L"Dienst \xe4") && dl == 8);
        dl = 64; CHECK(GetServiceDisplayNameA(scm, "TitaniaTestSvc", da8, &dl) && !strcmp(da8, "Dienst \xe4") && dl == 64);
        dl = 64; CHECK(GetServiceKeyNameA(scm, "Dienst \xe4", da8, &dl) && !strcmp(da8, "TitaniaTestSvc"));
        dl = 64; CHECK(GetServiceKeyNameW(scm, L"Dienst \xe4", dw8, &dl) && !wcscmp(dw8, NAME));
        BYTE cb2[4096]; QUERY_SERVICE_CONFIGA *qca = (QUERY_SERVICE_CONFIGA *)cb2;
        CHECK(QueryServiceConfigA(svc, qca, sizeof cb2, &need) && !strcmp(qca->lpDisplayName, "Dienst \xe4"));
        CHECK(ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"Titania Test Service"));
    } else printf("note: ANSI code page %u, the 1252 service strings are not checked\n", GetACP());
    SERVICE_DESCRIPTIONW desc = { (WCHAR *)L"started by tests/services.c" };
    CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc));
    test_enum_config(svc);
    test_rights(scm);
    test_hkcu_local_service(svc);
    test_kernel_driver(scm);
    test_coremessaging_service(scm);
    SERVICE_STATUS st;
    /* a state file left by a service whose PID now belongs to another process (a PID namespace, a reboot) is stale:
     * the service is stopped and starts (bug: kill(pid, 0) took the reused PID for the service, so StartService said
     * ERROR_SERVICE_ALREADY_RUNNING forever). The PID here is this process', with another start time. */
    char sp_path[MAX_PATH + 64];
    const char *pfx = getenv("TITANIA_PREFIX");
    if (pfx && *pfx == '/' && strlen(pfx) < MAX_PATH) {
        snprintf(sp_path, sizeof sp_path, "Z:%s/services/titaniatestsvc.state", pfx);
        FILE *sf = fopen(sp_path, "w");
        CHECK(sf != NULL);
        if (sf) { fprintf(sf, "16 4 1 0 0 0 0 %lu 1 12345\n", GetCurrentProcessId()); fclose(sf); }
        CHECK(QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED);
    } else printf("note: no TITANIA_PREFIX, the stale state file is not checked\n");
    CHECK(QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED);
    CHECK(!ControlService(svc, SERVICE_CONTROL_STOP, &st) && GetLastError() == ERROR_SERVICE_NOT_ACTIVE);

    /* start with an argument; ServiceMain sees the name first. Our environment is not the service's. */
    const WCHAR *args[] = { L"hello-arg" };
    SetEnvironmentVariableW(L"TITANIA_TEST_CALLER_VAR", L"1");
    CHECK(StartServiceW(svc, 1, args));
    SetEnvironmentVariableW(L"TITANIA_TEST_CALLER_VAR", NULL);
    CHECK(wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    CHECK(!StartServiceW(svc, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
    SERVICE_STATUS_PROCESS sp; DWORD spn;
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &spn) && sp.dwProcessId && sp.dwProcessId != GetCurrentProcessId() &&
          sp.dwControlsAccepted == (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN));
    /* the other process, seen from here: its image and a toolhelp snapshot entry */
    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, sp.dwProcessId);
    WCHAR img2[MAX_PATH]; DWORD il2 = MAX_PATH;
    CHECK(ph && QueryFullProcessImageNameW(ph, 0, img2, &il2) && !wcscmp(img2, self));
    if (ph) CloseHandle(ph);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = { sizeof pe }; int seen = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == sp.dwProcessId && !wcscmp(pe.szExeFile, L"services.exe")) seen++;
    CHECK(seen == 1);
    CloseHandle(snap);
    CHECK(ControlService(svc, 200, &st) && st.dwCurrentState == SERVICE_RUNNING);
    CHECK(ControlService(svc, SERVICE_CONTROL_INTERROGATE, &st));
    CHECK(!ControlService(svc, SERVICE_CONTROL_PAUSE, &st) && GetLastError() == ERROR_INVALID_SERVICE_CONTROL);
    /* only the SCM sends SHUTDOWN, PRESHUTDOWN and the other codes up to 127: ERROR_INVALID_PARAMETER, also for an
     * administrator's handle with every right; a control the service does not accept never reaches it (H1) */
    static const DWORD scm_only[] = { 0, SERVICE_CONTROL_SHUTDOWN, 11, 12, 13, 14, SERVICE_CONTROL_PRESHUTDOWN, 16, 127, 256, 0x10000 };
    for (unsigned i = 0; i < sizeof scm_only / sizeof *scm_only; i++) {
        SetLastError(0xdeadbeef);
        if (ControlService(svc, scm_only[i], &st) || GetLastError() != ERROR_INVALID_PARAMETER) { printf("FAIL ControlService(%lu): error %lu\n", scm_only[i], GetLastError()); fails++; }
    }
    SetLastError(0xdeadbeef); CHECK(!ControlService(svc, SERVICE_CONTROL_PARAMCHANGE, &st) && GetLastError() == ERROR_INVALID_SERVICE_CONTROL);
    SetLastError(0xdeadbeef); CHECK(!ControlService(svc, SERVICE_CONTROL_NETBINDADD, &st) && GetLastError() == ERROR_INVALID_SERVICE_CONTROL);
    CHECK(QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING);
    DWORD en = 0, ec = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, NULL, 0, &en, &ec, NULL, NULL);
    BYTE *eb = (BYTE *)malloc(en); int listed = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, eb, en, &en, &ec, NULL, NULL))
        for (DWORD i = 0; i < ec; i++) if (!wcscmp(((ENUM_SERVICE_STATUS_PROCESSW *)eb)[i].lpServiceName, NAME)) listed++;
    CHECK(listed == 1);
    free(eb);

    /* stop it */
    CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st));
    CHECK(wait_state(svc, SERVICE_STOPPED) == SERVICE_STOPPED);
    char line[256] = "";
    FILE *f = fopen(marker, "r");
    if (f) { fgets(line, sizeof line, f); }
    CHECK(strstr(line, "argc=2 argv0=TitaniaTestSvc argv1=hello-arg") != NULL);
    if (!strstr(line, "callervar=0 cwd32=1")) { printf("FAIL the service's environment or directory: %s", line); fails++; }   /* M4 */
    CHECK(strstr(line, " bits=1 ") != NULL);
    SetLastError(0xdeadbeef);   /* the boot was accepted at logon (it returned TRUE) */
    CHECK(!NotifyBootConfigStatus(TRUE) && GetLastError() == ERROR_BOOT_ALREADY_ACCEPTED);
    char second[64] = ""; if (f) { fgets(second, sizeof second, f); fclose(f); }
    CHECK(!strcmp(second, "control200\n"));
    DeleteFileA(marker);
    test_sc_start_pipe(svc);

    CHECK(DeleteService(svc));
    CHECK(CloseServiceHandle(svc));
    CHECK(OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\" NAME, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(CloseServiceHandle(scm));
    if (!fails) printf("SERVICES OK\n");
    return fails != 0;
}
