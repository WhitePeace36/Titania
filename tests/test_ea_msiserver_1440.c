/*
 * Regression test for EA App Installer ("Windows Installer service (msiserver) not responding")
 * and sibling SCM built-in service fixes:
 *   1. msiserver, DcomLaunch, RpcEptMapper, TrustedInstaller, stisvc registered in SCM + registry skeleton parity
 *   2. ChangeServiceConfigW no-op (SERVICE_DEMAND_START) on msiserver succeeds; invalid param -> 87; disable -> 5
 *   3. Cross-process demand-start builtin state + non-zero live dwProcessId (msiserver, TrustedInstaller, Spooler)
 *      across QueryServiceStatusEx, WMI Win32_Service, ControlService(STOP), and NotifyServiceStatusChangeW
 *   4. msiexec.exe /V returns 1063 outside SCM (not 1639), serves RUNNING/STOP cleanly under SCM; /RegServer -> 0
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BOOL query_status_ex(SC_HANDLE svc, SERVICE_STATUS_PROCESS *ssp)
{
    DWORD need = 0;
    memset(ssp, 0, sizeof(*ssp));
    return QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)ssp, sizeof(*ssp), &need);
}

static int run_self(const WCHAR *arg, DWORD *exit_code)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return 0;
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", self, arg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = ec;
    return w == WAIT_OBJECT_0;
}

static int run_cmd(const WCHAR *cmdline, DWORD *exit_code)
{
    WCHAR cmd[512];
    wcsncpy(cmd, cmdline, 511);
    cmd[511] = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = ec;
    return w == WAIT_OBJECT_0;
}

static void check_wmi_msiserver_running(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svcs = NULL;
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svcs);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svcs, "ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (svcs) {
            BSTR wql = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT Name, State, ProcessId, StartMode, PathName FROM Win32_Service WHERE Name='msiserver'");
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svcs, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            SysFreeString(wql);
            SysFreeString(q);
            CHECK(SUCCEEDED(hr) && en, "ExecQuery(Win32_Service msiserver) hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *obj = NULL;
                ULONG ret = 0;
                hr = IEnumWbemClassObject_Next(en, 5000, 1, &obj, &ret);
                CHECK(hr == S_OK && ret == 1 && obj, "WMI msiserver row missing (hr=0x%08lx ret=%lu)", (unsigned long)hr, ret);
                if (obj) {
                    VARIANT v;
                    VariantInit(&v);
                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"State", 0, &v, NULL, NULL)) &&
                          V_VT(&v) == VT_BSTR && _wcsicmp(V_BSTR(&v), L"Running") == 0,
                          "WMI msiserver State=%ls (want Running)", V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"<non-bstr>");
                    VariantClear(&v);

                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"ProcessId", 0, &v, NULL, NULL)) &&
                          (V_VT(&v) == VT_I4 || V_VT(&v) == VT_UI4) && V_UI4(&v) != 0,
                          "WMI msiserver ProcessId=%lu (want != 0)", (unsigned long)V_UI4(&v));
                    VariantClear(&v);

                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"StartMode", 0, &v, NULL, NULL)) &&
                          V_VT(&v) == VT_BSTR && _wcsicmp(V_BSTR(&v), L"Manual") == 0,
                          "WMI msiserver StartMode=%ls (want Manual)", V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"<non-bstr>");
                    VariantClear(&v);

                    IWbemClassObject_Release(obj);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svcs);
        }
        IWbemLocator_Release(loc);
    }
    CoUninitialize();
}

static int child_check(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "child OpenSCManagerW err=%lu", GetLastError());
    if (!scm) return 1;

    SC_HANDLE msi = OpenServiceW(scm, L"msiserver", SERVICE_QUERY_STATUS | SERVICE_STOP);
    CHECK(msi != NULL, "child OpenServiceW(msiserver) err=%lu", GetLastError());
    if (msi) {
        SERVICE_STATUS_PROCESS ssp;
        CHECK(query_status_ex(msi, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
              "child msiserver expected RUNNING+pid!=0, got state=%lu pid=%lu", ssp.dwCurrentState, ssp.dwProcessId);
    }

    check_wmi_msiserver_running();

    /* Child starts sibling 0x10 demand-start builtins: TrustedInstaller + Spooler */
    static const WCHAR *const sibs[] = { L"TrustedInstaller", L"Spooler" };
    for (int i = 0; i < 2; i++) {
        SC_HANDLE h = OpenServiceW(scm, sibs[i], SERVICE_START | SERVICE_QUERY_STATUS);
        CHECK(h != NULL, "child OpenServiceW(%ls) err=%lu", sibs[i], GetLastError());
        if (h) {
            CHECK(StartServiceW(h, 0, NULL), "child StartServiceW(%ls) err=%lu", sibs[i], GetLastError());
            SERVICE_STATUS_PROCESS ssp;
            CHECK(query_status_ex(h, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
                  "child %ls state=%lu pid=%lu", sibs[i], ssp.dwCurrentState, ssp.dwProcessId);
            CloseServiceHandle(h);
        }
    }

    /* Child stops msiserver so parent must observe STOPPED across processes */
    if (msi) {
        SERVICE_STATUS st;
        CHECK(ControlService(msi, SERVICE_CONTROL_STOP, &st) && st.dwCurrentState == SERVICE_STOPPED,
              "child ControlService(STOP msiserver) err=%lu state=%lu", GetLastError(), st.dwCurrentState);
        SERVICE_STATUS_PROCESS ssp;
        CHECK(query_status_ex(msi, &ssp) && ssp.dwCurrentState == SERVICE_STOPPED && ssp.dwProcessId == 0,
              "child msiserver after STOP state=%lu pid=%lu", ssp.dwCurrentState, ssp.dwProcessId);
        CloseServiceHandle(msi);
    }

    CloseServiceHandle(scm);
    return g_fails ? 1 : 0;
}

static int child_start_msi(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 2;
    SC_HANDLE msi = OpenServiceW(scm, L"msiserver", SERVICE_START);
    if (!msi) { CloseServiceHandle(scm); return 3; }
    BOOL ok = StartServiceW(msi, 0, NULL);
    CloseServiceHandle(msi);
    CloseServiceHandle(scm);
    return ok ? 0 : 4;
}

static int g_notify_fired;
static DWORD g_notify_trig;
static SERVICE_STATUS_PROCESS g_notify_ssp;

static void CALLBACK on_msi_notify(void *param)
{
    SERVICE_NOTIFYW *n = (SERVICE_NOTIFYW *)param;
    g_notify_fired = 1;
    g_notify_trig = n->dwNotificationTriggered;
    g_notify_ssp = n->ServiceStatus;
}

static void check_service_reg_parity(SC_HANDLE scm, const WCHAR *name, DWORD want_type, DWORD want_start,
                                     const WCHAR *want_display, const WCHAR *want_acct)
{
    SC_HANDLE s = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    CHECK(s != NULL, "OpenServiceW(%ls) err=%lu", name, GetLastError());
    if (!s) return;

    BYTE buf[4096];
    DWORD need = 0;
    QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)buf;
    CHECK(QueryServiceConfigW(s, qc, sizeof(buf), &need), "QueryServiceConfigW(%ls) err=%lu", name, GetLastError());
    if (need > 0) {
        CHECK(qc->dwServiceType == want_type, "%ls type=%lu want=%lu", name, qc->dwServiceType, want_type);
        CHECK(qc->dwStartType == want_start, "%ls start=%lu want=%lu", name, qc->dwStartType, want_start);
        CHECK(wcscmp(qc->lpDisplayName, want_display) == 0, "%ls display=%ls want=%ls", name, qc->lpDisplayName, want_display);
        CHECK(_wcsicmp(qc->lpServiceStartName, want_acct) == 0, "%ls acct=%ls want=%ls", name, qc->lpServiceStartName, want_acct);

        WCHAR key[256], img[512], ex[512], disp[256], acct[128];
        swprintf(key, 256, L"SYSTEM\\CurrentControlSet\\Services\\%ls", name);
        DWORD dw = 99, cb = sizeof(dw), rtype = 0;
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"Start", RRF_RT_REG_DWORD, NULL, &dw, &cb) == ERROR_SUCCESS && dw == want_start,
              "%ls reg Start=%lu", name, dw);
        cb = sizeof(dw);
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"Type", RRF_RT_REG_DWORD, NULL, &dw, &cb) == ERROR_SUCCESS && dw == want_type,
              "%ls reg Type=%lu", name, dw);
        cb = sizeof(dw);
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ErrorControl", RRF_RT_REG_DWORD, NULL, &dw, &cb) == ERROR_SUCCESS && dw == 1,
              "%ls reg ErrorControl=%lu", name, dw);
        cb = sizeof(disp);
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"DisplayName", RRF_RT_REG_SZ | RRF_NOEXPAND, NULL, disp, &cb) == ERROR_SUCCESS &&
              wcscmp(disp, want_display) == 0, "%ls reg DisplayName=%ls", name, disp);
        cb = sizeof(acct);
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ObjectName", RRF_RT_REG_SZ | RRF_NOEXPAND, NULL, acct, &cb) == ERROR_SUCCESS &&
              _wcsicmp(acct, want_acct) == 0, "%ls reg ObjectName=%ls", name, acct);
        cb = sizeof(img);
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ImagePath", RRF_RT_ANY | RRF_NOEXPAND, &rtype, img, &cb) == ERROR_SUCCESS &&
              rtype == REG_EXPAND_SZ && ExpandEnvironmentStringsW(img, ex, 512) > 0 &&
              _wcsicmp(ex, qc->lpBinaryPathName) == 0, "%ls reg ImagePath=%ls vs SCM=%ls", name, ex, qc->lpBinaryPathName);
    }
    CloseServiceHandle(s);
}

static void test_msiexec_v_under_scm(SC_HANDLE scm)
{
    const WCHAR *svc_name = L"T1440MsiExecV";
    SC_HANDLE old = OpenServiceW(scm, svc_name, DELETE | SERVICE_STOP);
    if (old) {
        SERVICE_STATUS st;
        ControlService(old, SERVICE_CONTROL_STOP, &st);
        DeleteService(old);
        CloseServiceHandle(old);
    }
    SC_HANDLE h = CreateServiceW(scm, svc_name, L"T1440 msiexec /V test",
                                 SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                 SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 L"C:\\windows\\system32\\msiexec.exe /V",
                                 NULL, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateServiceW(T1440MsiExecV) err=%lu", GetLastError());
    if (!h) return;

    CHECK(StartServiceW(h, 0, NULL), "StartServiceW(T1440MsiExecV) err=%lu", GetLastError());
    SERVICE_STATUS_PROCESS ssp;
    int reached_run = 0;
    for (int i = 0; i < 50; i++) {
        if (query_status_ex(h, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING) { reached_run = 1; break; }
        Sleep(50);
    }
    CHECK(reached_run && ssp.dwProcessId != 0, "T1440MsiExecV did not reach RUNNING (state=%lu pid=%lu)",
          ssp.dwCurrentState, ssp.dwProcessId);

    SERVICE_STATUS st;
    CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st), "ControlService(STOP T1440MsiExecV) err=%lu", GetLastError());
    int reached_stop = 0;
    for (int i = 0; i < 50; i++) {
        if (query_status_ex(h, &ssp) && ssp.dwCurrentState == SERVICE_STOPPED) { reached_stop = 1; break; }
        Sleep(50);
    }
    CHECK(reached_stop, "T1440MsiExecV did not reach STOPPED (state=%lu)", ssp.dwCurrentState);
    CHECK(DeleteService(h), "DeleteService(T1440MsiExecV) err=%lu", GetLastError());
    CloseServiceHandle(h);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child_check") == 0) return child_check();
    if (argc >= 2 && strcmp(argv[1], "child_start_msi") == 0) return child_start_msi();

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (!scm) return 1;

    /* 1. Built-in SCM + registry skeleton parity */
    check_service_reg_parity(scm, L"msiserver", SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                             L"Windows Installer", L"LocalSystem");
    check_service_reg_parity(scm, L"DcomLaunch", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"DCOM Server Process Launcher", L"LocalSystem");
    check_service_reg_parity(scm, L"RpcEptMapper", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"RPC Endpoint Mapper", L"NT AUTHORITY\\NetworkService");
    check_service_reg_parity(scm, L"TrustedInstaller", SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                             L"Windows Modules Installer", L"LocalSystem");
    check_service_reg_parity(scm, L"stisvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"Windows Image Acquisition (WIA)", L"NT AUTHORITY\\LocalService");
    /* 14 additional Win11 26100 standard services */
    check_service_reg_parity(scm, L"AudioEndpointBuilder", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Windows Audio Endpoint Builder", L"LocalSystem");
    check_service_reg_parity(scm, L"BFE", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Base Filtering Engine", L"NT AUTHORITY\\LocalService");
    check_service_reg_parity(scm, L"mpssvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Windows Defender Firewall", L"NT AUTHORITY\\LocalService");
    check_service_reg_parity(scm, L"NlaSvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Network Location Awareness", L"NT AUTHORITY\\NetworkService");
    check_service_reg_parity(scm, L"netprofm", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"Network List Service", L"NT AUTHORITY\\LocalService");
    check_service_reg_parity(scm, L"LanmanServer", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Server", L"LocalSystem");
    check_service_reg_parity(scm, L"WinHttpAutoProxySvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"WinHTTP Web Proxy Auto-Discovery Service", L"NT AUTHORITY\\LocalService");
    check_service_reg_parity(scm, L"VaultSvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"Credential Manager", L"LocalSystem");
    check_service_reg_parity(scm, L"FontCache", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Windows Font Cache Service", L"NT AUTHORITY\\LocalService");
    check_service_reg_parity(scm, L"SENS", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"System Event Notification Service", L"LocalSystem");
    check_service_reg_parity(scm, L"hidserv", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"Human Interface Device Service", L"LocalSystem");
    check_service_reg_parity(scm, L"WlanSvc", SERVICE_WIN32_SHARE_PROCESS, SERVICE_DEMAND_START,
                             L"WLAN AutoConfig", L"LocalSystem");
    check_service_reg_parity(scm, L"LSM", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Local Session Manager", L"LocalSystem");
    check_service_reg_parity(scm, L"SamSs", SERVICE_WIN32_SHARE_PROCESS, SERVICE_AUTO_START,
                             L"Security Accounts Manager", L"LocalSystem");

    /* Verify running Win11 services report SERVICE_RUNNING + non-zero PID (and LSM/SamSs stay 0x20, never split) */
    static const WCHAR *const must_run[] = {
        L"AudioEndpointBuilder", L"BFE", L"mpssvc", L"NlaSvc", L"netprofm",
        L"LanmanServer", L"FontCache", L"SENS", L"LSM", L"SamSs"
    };
    for (size_t i = 0; i < sizeof(must_run) / sizeof(must_run[0]); i++) {
        SC_HANDLE hs = OpenServiceW(scm, must_run[i], SERVICE_QUERY_STATUS);
        CHECK(hs != NULL, "OpenServiceW(%ls) err=%lu", must_run[i], GetLastError());
        if (hs) {
            SERVICE_STATUS_PROCESS ssp;
            CHECK(query_status_ex(hs, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
                  "%ls expected RUNNING+pid!=0, got state=%lu pid=%lu", must_run[i], ssp.dwCurrentState, ssp.dwProcessId);
            if (!wcscmp(must_run[i], L"LSM") || !wcscmp(must_run[i], L"SamSs"))
                CHECK(ssp.dwServiceType == SERVICE_WIN32_SHARE_PROCESS, "%ls type=0x%lx (want 0x20)", must_run[i], ssp.dwServiceType);
            CloseServiceHandle(hs);
        }
    }

    /* DcomLaunch & RpcEptMapper: running, never split (0x20), live svchost PID matching PlugPlay / RpcSs */
    SC_HANDLE hDcom = OpenServiceW(scm, L"DcomLaunch", SERVICE_QUERY_STATUS);
    SC_HANDLE hPlug = OpenServiceW(scm, L"PlugPlay", SERVICE_QUERY_STATUS);
    SC_HANDLE hEpt  = OpenServiceW(scm, L"RpcEptMapper", SERVICE_QUERY_STATUS);
    SC_HANDLE hRpc  = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_STATUS);
    if (hDcom && hPlug && hEpt && hRpc) {
        SERVICE_STATUS_PROCESS sd, sp, se, sr;
        CHECK(query_status_ex(hDcom, &sd) && sd.dwCurrentState == SERVICE_RUNNING && sd.dwServiceType == SERVICE_WIN32_SHARE_PROCESS && sd.dwProcessId != 0,
              "DcomLaunch status state=%lu type=0x%lx pid=%lu", sd.dwCurrentState, sd.dwServiceType, sd.dwProcessId);
        CHECK(query_status_ex(hPlug, &sp) && sd.dwProcessId == sp.dwProcessId,
              "DcomLaunch pid=%lu != PlugPlay pid=%lu", sd.dwProcessId, sp.dwProcessId);
        CHECK(query_status_ex(hEpt, &se) && se.dwCurrentState == SERVICE_RUNNING && se.dwServiceType == SERVICE_WIN32_SHARE_PROCESS && se.dwProcessId != 0,
              "RpcEptMapper status state=%lu type=0x%lx pid=%lu", se.dwCurrentState, se.dwServiceType, se.dwProcessId);
        CHECK(query_status_ex(hRpc, &sr) && se.dwProcessId == sr.dwProcessId,
              "RpcEptMapper pid=%lu != RpcSs pid=%lu", se.dwProcessId, sr.dwProcessId);
    }
    if (hDcom) CloseServiceHandle(hDcom);
    if (hPlug) CloseServiceHandle(hPlug);
    if (hEpt) CloseServiceHandle(hEpt);
    if (hRpc) CloseServiceHandle(hRpc);

    /* 2. msiserver ChangeServiceConfigW + StartServiceW + cross-process visibility */
    SC_HANDLE msi = OpenServiceW(scm, L"msiserver", SERVICE_ALL_ACCESS);
    CHECK(msi != NULL, "OpenServiceW(msiserver) err=%lu", GetLastError());
    if (msi) {
        /* No-op ChangeServiceConfigW (ensure SERVICE_DEMAND_START before StartServiceW) succeeds */
        CHECK(ChangeServiceConfigW(msi, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                                   NULL, NULL, NULL, NULL, NULL, NULL, NULL),
              "ChangeServiceConfigW(msiserver DEMAND_START) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!ChangeServiceConfigW(msi, SERVICE_NO_CHANGE, 99, SERVICE_NO_CHANGE,
                                    NULL, NULL, NULL, NULL, NULL, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "ChangeServiceConfigW(invalid start) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!ChangeServiceConfigW(msi, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
                                    NULL, NULL, NULL, NULL, NULL, NULL, NULL) &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "ChangeServiceConfigW(msiserver DISABLED) err=%lu", GetLastError());

        SERVICE_STATUS_PROCESS ssp;
        CHECK(query_status_ex(msi, &ssp) && ssp.dwCurrentState == SERVICE_STOPPED && ssp.dwProcessId == 0,
              "initial msiserver state=%lu pid=%lu", ssp.dwCurrentState, ssp.dwProcessId);

        CHECK(StartServiceW(msi, 0, NULL), "StartServiceW(msiserver) err=%lu", GetLastError());
        CHECK(query_status_ex(msi, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0 &&
              ssp.dwControlsAccepted == (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN),
              "started msiserver state=%lu pid=%lu ctrl=0x%lx", ssp.dwCurrentState, ssp.dwProcessId, ssp.dwControlsAccepted);

        /* Second StartServiceW must fail with ERROR_SERVICE_ALREADY_RUNNING */
        SetLastError(0);
        CHECK(!StartServiceW(msi, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING,
              "double StartServiceW(msiserver) err=%lu", GetLastError());

        /* Child verifies cross-process msiserver RUNNING + WMI + starts TrustedInstaller/Spooler + stops msiserver */
        DWORD child_ec = 999;
        CHECK(run_self(L"child_check", &child_ec) && child_ec == 0, "child_check failed ec=%lu", child_ec);

        /* Parent must now see msiserver STOPPED (stopped by child) */
        CHECK(query_status_ex(msi, &ssp) && ssp.dwCurrentState == SERVICE_STOPPED && ssp.dwProcessId == 0,
              "parent msiserver after child STOP: state=%lu pid=%lu", ssp.dwCurrentState, ssp.dwProcessId);

        /* Parent must see TrustedInstaller & Spooler RUNNING + pid!=0 (started by child), then stop them */
        static const WCHAR *const sibs[] = { L"TrustedInstaller", L"Spooler" };
        for (int i = 0; i < 2; i++) {
            SC_HANDLE h = OpenServiceW(scm, sibs[i], SERVICE_QUERY_STATUS | SERVICE_STOP);
            CHECK(h != NULL, "parent OpenServiceW(%ls) err=%lu", sibs[i], GetLastError());
            if (h) {
                CHECK(query_status_ex(h, &ssp) && ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
                      "parent %ls expected RUNNING+pid!=0, got state=%lu pid=%lu", sibs[i], ssp.dwCurrentState, ssp.dwProcessId);
                SERVICE_STATUS st;
                CHECK(ControlService(h, SERVICE_CONTROL_STOP, &st) && st.dwCurrentState == SERVICE_STOPPED,
                      "parent stop %ls err=%lu", sibs[i], GetLastError());
                CloseServiceHandle(h);
            }
        }

        /* 3. Cross-process NotifyServiceStatusChangeW on msiserver */
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof(sn));
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = on_msi_notify;
        g_notify_fired = 0;
        DWORD nrc = NotifyServiceStatusChangeW(msi, SERVICE_NOTIFY_RUNNING, &sn);
        CHECK(nrc == ERROR_SUCCESS, "NotifyServiceStatusChangeW(msiserver) rc=%lu", nrc);
        if (nrc == ERROR_SUCCESS) {
            DWORD ec2 = 999;
            CHECK(run_self(L"child_start_msi", &ec2) && ec2 == 0, "child_start_msi ec=%lu", ec2);
            for (int i = 0; i < 40 && !g_notify_fired; i++) SleepEx(50, TRUE);
            CHECK(g_notify_fired && (g_notify_trig & SERVICE_NOTIFY_RUNNING) &&
                  g_notify_ssp.dwCurrentState == SERVICE_RUNNING && g_notify_ssp.dwProcessId != 0,
                  "cross-proc notify fired=%d trig=0x%lx state=%lu pid=%lu",
                  g_notify_fired, g_notify_trig, g_notify_ssp.dwCurrentState, g_notify_ssp.dwProcessId);
            SERVICE_STATUS st;
            CHECK(ControlService(msi, SERVICE_CONTROL_STOP, &st) && st.dwCurrentState == SERVICE_STOPPED,
                  "cleanup stop msiserver err=%lu", GetLastError());
        }
        CloseServiceHandle(msi);
    }

    /* 4. msiexec.exe /V outside SCM -> 1063 (not 1639); /RegServer -> 0; /V under SCM -> RUNNING/STOP */
    DWORD ec = 0;
    CHECK(run_cmd(L"C:\\windows\\system32\\msiexec.exe /V", &ec) && ec == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
          "msiexec /V outside SCM ec=%lu (want 1063)", ec);
    CHECK(run_cmd(L"C:\\windows\\system32\\msiexec.exe -v", &ec) && ec == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
          "msiexec -v outside SCM ec=%lu (want 1063)", ec);
    CHECK(run_cmd(L"C:\\windows\\system32\\msiexec.exe /RegServer", &ec) && ec == 0,
          "msiexec /RegServer ec=%lu (want 0)", ec);
    test_msiexec_v_under_scm(scm);

    CloseServiceHandle(scm);
    if (g_fails) {
        fprintf(stderr, "TEST_EA_MSISERVER_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_EA_MSISERVER_1440 OK\n");
    return 0;
}
