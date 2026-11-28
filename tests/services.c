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
    SERVICE_DESCRIPTIONW desc = { (WCHAR *)L"started by tests/services.c" };
    CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc));
    SERVICE_STATUS st;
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
