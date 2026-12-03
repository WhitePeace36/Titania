/* Service control manager: install this program as a service, start it, control it, stop and
 * delete it. Run without arguments; the SCM starts the copy that runs as the service ("service"). */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define NAME L"TitaniaTestSvc"
static SERVICE_STATUS_HANDLE sh;
static SERVICE_STATUS ss;
static HANDLE stop_ev;
static char marker[MAX_PATH];

static void report(DWORD state)
{
    ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS; ss.dwCurrentState = state;
    ss.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0;
    SetServiceStatus(sh, &ss);
}
static DWORD WINAPI handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP) { report(SERVICE_STOP_PENDING); SetEvent(stop_ev); return NO_ERROR; }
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
    if (f) { fprintf(f, "argc=%lu argv0=%ls argv1=%ls\n", argc, argc > 0 ? argv[0] : L"", argc > 1 ? argv[1] : L""); fclose(f); }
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
    CHECK(EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, total * 2 > part ? total : part, &need, &count, &resume, NULL) || GetLastError() == ERROR_MORE_DATA);
    CHECK(got + count == all && resume == 0 && need == 0);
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
    CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, (BYTE *)&pi, sizeof pi, &need) && need == sizeof pi && pi.dwPreshutdownTimeout == 180000);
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
        CHECK(QueryServiceConfig2W(svc, SERVICE_CONFIG_TRIGGER_INFO, fb, sizeof fb, &fn) && fn == sizeof(trigger_info_t));
        for (DWORD i = 0; i < sizeof(trigger_info_t); i++) if (fb[i]) { CHECK(!"trigger info byte left unwritten"); break; }
    }
    /* QueryServiceStatusEx */
    SERVICE_STATUS_PROCESS sp;
    SetLastError(0xdeadbeef); CHECK(!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, NULL) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdeadbeef); CHECK(!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp - 1, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == sizeof sp);
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need) && sp.dwCurrentState == SERVICE_STOPPED && sp.dwProcessId == 0);
}

int main(int argc, char **argv)
{
    GetTempPathA(MAX_PATH, marker); strcat(marker, "titania-svc-test.txt");
    if (argc > 1 && !strcmp(argv[1], "service")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)NAME, service_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)NAME, service_main }, { NULL, NULL } };
    CHECK(!StartServiceCtrlDispatcherW(table) && GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);   /* not started by the SCM */

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL);
    SC_HANDLE old = OpenServiceW(scm, NAME, SERVICE_ALL_ACCESS);   /* left over from an earlier run */
    if (old) { SERVICE_STATUS st; ControlService(old, SERVICE_CONTROL_STOP, &st); DeleteService(old); CloseServiceHandle(old); }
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
        dl = 64; CHECK(GetServiceDisplayNameA(scm, "TitaniaTestSvc", da8, &dl) && !strcmp(da8, "Dienst \xe4") && dl == 8);
        dl = 64; CHECK(GetServiceKeyNameA(scm, "Dienst \xe4", da8, &dl) && !strcmp(da8, "TitaniaTestSvc"));
        dl = 64; CHECK(GetServiceKeyNameW(scm, L"Dienst \xe4", dw8, &dl) && !wcscmp(dw8, NAME));
        BYTE cb2[4096]; QUERY_SERVICE_CONFIGA *qca = (QUERY_SERVICE_CONFIGA *)cb2;
        CHECK(QueryServiceConfigA(svc, qca, sizeof cb2, &need) && !strcmp(qca->lpDisplayName, "Dienst \xe4"));
        CHECK(ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"Titania Test Service"));
    } else printf("note: ANSI code page %u, the 1252 service strings are not checked\n", GetACP());
    SERVICE_DESCRIPTIONW desc = { (WCHAR *)L"started by tests/services.c" };
    CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc));
    test_enum_config(svc);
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

    /* start with an argument; ServiceMain sees the name first */
    const WCHAR *args[] = { L"hello-arg" };
    CHECK(StartServiceW(svc, 1, args));
    CHECK(wait_state(svc, SERVICE_RUNNING) == SERVICE_RUNNING);
    CHECK(!StartServiceW(svc, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
    SERVICE_STATUS_PROCESS sp; DWORD spn;
    CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &spn) && sp.dwProcessId && sp.dwProcessId != GetCurrentProcessId() &&
          sp.dwControlsAccepted == SERVICE_ACCEPT_STOP);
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
    char second[64] = ""; if (f) { fgets(second, sizeof second, f); fclose(f); }
    CHECK(!strcmp(second, "control200\n"));
    DeleteFileA(marker);

    CHECK(DeleteService(svc));
    CHECK(CloseServiceHandle(svc));
    CHECK(OpenServiceW(scm, NAME, SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\" NAME, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(CloseServiceHandle(scm));
    if (!fails) printf("SERVICES OK\n");
    return fails != 0;
}
