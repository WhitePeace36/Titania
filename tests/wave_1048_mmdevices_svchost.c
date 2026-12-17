/*
 * Wave 1048 (AION 2 bb64.dll, Windows 11 parity; run in a fresh prefix):
 *   1. HKLM\...\MMDevices\Audio\{Render,Capture} are filled before any IMMDeviceEnumerator of the process: the first
 *      RegOpenKeyEx / NtOpenKey of the path sees the render endpoint (DeviceState, Properties), as Windows' Audio
 *      Endpoint Builder has it at boot (bug: empty until the process's first enumerator).
 *   2. Every running svchost.exe service's PID is a listed process whose CommandLine is the service's PathName
 *      (Windows 11's split host: PathName + " -s <name>"), by SCM and by WMI; services of two svchost groups never
 *      share one process (bug: one "-k netsvcs -p" host for all 7 groups, RpcSs' "-k rpcss -p" included).
 */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define MMDEV L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio"

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID Sd, Sqos; } OATTR;
typedef LONG (NTAPI *NtOpenKey_t)(HANDLE *, ACCESS_MASK, OATTR *);
typedef LONG (NTAPI *NtQueryKey_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (NTAPI *NtClose_t)(HANDLE);
typedef struct { LARGE_INTEGER LastWriteTime; ULONG TitleIndex, ClassOffset, ClassLength, SubKeys, MaxNameLen, MaxClassLen, Values,
                 MaxValueNameLen, MaxValueDataLen; WCHAR Class[1]; } KEY_FULL_INFO;

static LONG nt_open(const WCHAR *path, HANDLE *h)
{
    static NtOpenKey_t p;
    if (!p) p = (NtOpenKey_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenKey");
    USTR u = { (USHORT)(wcslen(path) * 2), (USHORT)(wcslen(path) * 2 + 2), (PWSTR)path };
    OATTR oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    *h = NULL;
    return p ? p(h, KEY_READ, &oa) : -1;
}

/* the first registry access of this process: no COM, no enumerator before it */
static void test_mmdevices(void)
{
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, MMDEV L"\\Render", 0, KEY_READ, &k) == ERROR_SUCCESS);
    DWORD subkeys = 0;
    CHECK(k && RegQueryInfoKeyW(k, NULL, NULL, NULL, &subkeys, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && subkeys >= 1);
    /* an endpoint: {guid} with DeviceState and its Properties */
    WCHAR name[128]; DWORD nl = 128;
    CHECK(k && RegEnumKeyExW(k, 0, name, &nl, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && name[0] == L'{');
    HKEY ep = NULL, props = NULL;
    DWORD state = 0, type = 0, sz = sizeof state;
    CHECK(k && RegOpenKeyExW(k, name, 0, KEY_READ, &ep) == ERROR_SUCCESS);
    CHECK(ep && RegQueryValueExW(ep, L"DeviceState", NULL, &type, (BYTE *)&state, &sz) == ERROR_SUCCESS && type == REG_DWORD &&
          state >= 1 && state <= 8);
    CHECK(ep && RegOpenKeyExW(ep, L"Properties", 0, KEY_READ, &props) == ERROR_SUCCESS);
    WCHAR guid[64]; DWORD gl = sizeof guid;
    CHECK(props && RegQueryValueExW(props, L"{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},4", NULL, &type, (BYTE *)guid, &gl) == ERROR_SUCCESS &&
          type == REG_SZ && !_wcsicmp(guid, name));   /* PKEY_AudioEndpoint_GUID: the key's own name */
    if (props) RegCloseKey(props);
    if (ep) RegCloseKey(ep);
    if (k) RegCloseKey(k);
    /* failure: an endpoint that is not there */
    HKEY none = (HKEY)1;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, MMDEV L"\\Render\\{00000000-0000-0000-0000-000000000000}", 0, KEY_READ, &none) == ERROR_FILE_NOT_FOUND &&
          none == NULL);
    /* relative to CurrentVersion, the path named one level at a time */
    HKEY cv = NULL, mm = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &cv) == ERROR_SUCCESS);
    CHECK(cv && RegOpenKeyExW(cv, L"MMDevices\\Audio\\Render", 0, KEY_READ, &mm) == ERROR_SUCCESS);
    if (mm) RegCloseKey(mm);
    if (cv) RegCloseKey(cv);

    /* NtOpenKey + NtQueryKey(KeyFullInformation) see the same; Capture is there too (Windows: also without a microphone) */
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtQueryKey_t qk = (NtQueryKey_t)(void *)GetProcAddress(nt, "NtQueryKey");
    NtClose_t cl = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");
    HANDLE h;
    CHECK(nt_open(L"\\Registry\\Machine\\" MMDEV L"\\Render", &h) == 0 && h);
    union { KEY_FULL_INFO i; BYTE b[512]; } fi; ULONG got = 0;
    CHECK(h && qk && qk(h, 2 /* KeyFullInformation */, &fi, sizeof fi, &got) == 0 && fi.i.SubKeys >= 1 && fi.i.SubKeys == subkeys);
    if (h && cl) cl(h);
    CHECK(nt_open(L"\\Registry\\Machine\\" MMDEV L"\\Capture", &h) == 0 && h);
    if (h && cl) cl(h);
    CHECK(nt_open(L"\\Registry\\Machine\\" MMDEV L"\\NoSuchFlow", &h) == (LONG)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */ && !h);
}

/* ---- svchost.exe services: PathName vs the host process's CommandLine ---- */
typedef struct { DWORD pid; WCHAR cmd[512]; } proc_t;
static proc_t procs[512];
static int nprocs;

static const WCHAR *cmd_of(DWORD pid)
{
    for (int i = 0; i < nprocs; i++) if (procs[i].pid == pid) return procs[i].cmd;
    return NULL;
}
static int is_svchost(const WCHAR *path)
{
    const WCHAR *s = wcsstr(path, L" -k ");
    if (!s || s - path < 11) return 0;
    return !_wcsnicmp(s - 11, L"svchost.exe", 11);
}
/* the host runs exactly the service's command line, or Windows 11's split host of it (+ " -s <name>") */
static int host_matches(const WCHAR *cmd, const WCHAR *path, const WCHAR *name)
{
    if (!cmd) return 0;
    size_t n = wcslen(path);
    if (wcsncmp(cmd, path, n)) return 0;   /* (case too: Windows' host runs the ImagePath as written) */
    if (!cmd[n]) return 1;
    return !_wcsnicmp(cmd + n, L" -s ", 4) && !_wcsicmp(cmd + n + 4, name);
}

static IEnumWbemClassObject *wmi_query(IWbemServices *svc, const WCHAR *q)
{
    IEnumWbemClassObject *en = NULL;
    BSTR wql = SysAllocString(L"WQL"), qs = SysAllocString(q);
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, qs, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(wql); SysFreeString(qs);
    return SUCCEEDED(hr) ? en : NULL;
}

typedef struct { WCHAR name[128], path[512]; DWORD pid; } svc_t;

static void check_services(const svc_t *s, int n, const char *who)
{
    int checked = 0;
    for (int i = 0; i < n; i++) {
        if (!is_svchost(s[i].path)) continue;
        if (!s[i].pid) {   /* a running service has its process (bug: a group's host gone while the others ran: 0 for good) */
            printf("FAIL %s %ls: running, pid 0\n", who, s[i].name);
            fails++;
            continue;
        }
        checked++;
        const WCHAR *cmd = cmd_of(s[i].pid);
        if (!host_matches(cmd, s[i].path, s[i].name)) {
            printf("FAIL %s %ls: pid %lu PathName '%ls' CommandLine '%ls'\n", who, s[i].name, s[i].pid, s[i].path, cmd ? cmd : L"(no process)");
            fails++;
        }
        for (int j = 0; j < i; j++)
            if (s[j].pid == s[i].pid && is_svchost(s[j].path) && _wcsicmp(s[j].path, s[i].path)) {
                printf("FAIL %s: %ls (%ls) and %ls (%ls) share pid %lu\n", who, s[i].name, s[i].path, s[j].name, s[j].path, s[i].pid);
                fails++;
            }
    }
    printf("%s: %d running svchost.exe services checked\n", who, checked);
    CHECK(checked >= 5);
}

static DWORD pid_of(const svc_t *s, int n, const WCHAR *name)
{
    for (int i = 0; i < n; i++) if (!_wcsicmp(s[i].name, name)) return s[i].pid;
    return 0;
}

static void test_svchost(void)
{
    static svc_t scm_s[256], wmi_s[256];
    int nscm = 0, nwmi = 0;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    CHECK(loc && SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc);
    SysFreeString(ns);
    if (!svc) { if (loc) IWbemLocator_Release(loc); return; }

    /* the SCM's view first: its PID lookup makes sure every group's host runs (they start with the process anyway) */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    DWORD need = 0, cnt = 0;
    CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, NULL, 0, &need, &cnt, NULL, NULL) &&
          GetLastError() == ERROR_MORE_DATA && need);
    ENUM_SERVICE_STATUS_PROCESSW *e = (ENUM_SERVICE_STATUS_PROCESSW *)malloc(need);
    CHECK(e && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, (BYTE *)e, need, &need, &cnt, NULL, NULL));
    for (DWORD i = 0; e && i < cnt && nscm < 256; i++) {
        SC_HANDLE h = OpenServiceW(scm, e[i].lpServiceName, SERVICE_QUERY_CONFIG);
        BYTE buf[8192]; DWORD n = 0;
        QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)buf;
        if (h && QueryServiceConfigW(h, qc, sizeof buf, &n) && qc->lpBinaryPathName) {
            svc_t *s = &scm_s[nscm++];
            lstrcpynW(s->name, e[i].lpServiceName, 128);
            lstrcpynW(s->path, qc->lpBinaryPathName, 512);
            s->pid = e[i].ServiceStatusProcess.dwProcessId;
        }
        if (h) CloseServiceHandle(h);
    }
    free(e);
    if (scm) CloseServiceHandle(scm);

    IEnumWbemClassObject *en = wmi_query(svc, L"SELECT ProcessId, CommandLine FROM Win32_Process");
    CHECK(en != NULL);
    for (IWbemClassObject *o = NULL; en && nprocs < 512; ) {
        ULONG ret = 0;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) != S_OK || !ret) break;
        VARIANT vp, vc; VariantInit(&vp); VariantInit(&vc);
        if (SUCCEEDED(IWbemClassObject_Get(o, L"ProcessId", 0, &vp, NULL, NULL)) && SUCCEEDED(IWbemClassObject_Get(o, L"CommandLine", 0, &vc, NULL, NULL))) {
            procs[nprocs].pid = V_VT(&vp) == VT_I4 ? (DWORD)V_I4(&vp) : V_VT(&vp) == VT_UI4 ? V_UI4(&vp) : 0;
            if (V_VT(&vc) == VT_BSTR && V_BSTR(&vc)) lstrcpynW(procs[nprocs].cmd, V_BSTR(&vc), 512);
            nprocs++;
        }
        VariantClear(&vp); VariantClear(&vc);
        IWbemClassObject_Release(o);
    }
    if (en) IEnumWbemClassObject_Release(en);

    en = wmi_query(svc, L"SELECT Name, ProcessId, PathName, State FROM Win32_Service");
    CHECK(en != NULL);
    for (IWbemClassObject *o = NULL; en && nwmi < 256; ) {
        ULONG ret = 0;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) != S_OK || !ret) break;
        VARIANT vn, vp, vpath, vs; VariantInit(&vn); VariantInit(&vp); VariantInit(&vpath); VariantInit(&vs);
        IWbemClassObject_Get(o, L"Name", 0, &vn, NULL, NULL);
        IWbemClassObject_Get(o, L"ProcessId", 0, &vp, NULL, NULL);
        IWbemClassObject_Get(o, L"PathName", 0, &vpath, NULL, NULL);
        IWbemClassObject_Get(o, L"State", 0, &vs, NULL, NULL);
        if (V_VT(&vn) == VT_BSTR && V_VT(&vpath) == VT_BSTR && V_VT(&vs) == VT_BSTR && !wcscmp(V_BSTR(&vs), L"Running")) {
            svc_t *s = &wmi_s[nwmi++];
            lstrcpynW(s->name, V_BSTR(&vn), 128);
            lstrcpynW(s->path, V_BSTR(&vpath), 512);
            s->pid = V_VT(&vp) == VT_I4 ? (DWORD)V_I4(&vp) : V_VT(&vp) == VT_UI4 ? V_UI4(&vp) : 0;
        }
        VariantClear(&vn); VariantClear(&vp); VariantClear(&vpath); VariantClear(&vs);
        IWbemClassObject_Release(o);
    }
    if (en) IEnumWbemClassObject_Release(en);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);

    check_services(scm_s, nscm, "SCM");
    check_services(wmi_s, nwmi, "WMI");
    /* two groups, two processes (Windows: RpcSs in "-k rpcss -p", Winmgmt in "-k netsvcs -p") */
    DWORD rpc = pid_of(scm_s, nscm, L"RpcSs"), wmi = pid_of(scm_s, nscm, L"Winmgmt");
    CHECK(rpc && wmi && rpc != wmi);
    CHECK(rpc == pid_of(wmi_s, nwmi, L"RpcSs") && wmi == pid_of(wmi_s, nwmi, L"Winmgmt"));
    CoUninitialize();
}

int main(void)
{
    test_mmdevices();
    test_svchost();
    printf(fails ? "WAVE_1048 FAILED (%d)\n" : "WAVE_1048 OK\n", fails);
    return fails ? 1 : 0;
}
