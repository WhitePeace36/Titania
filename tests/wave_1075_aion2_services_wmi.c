/*
 * Wave 1075 (AION 2 NCGuard / bb64.dll, Windows 11 parity; run in a fresh prefix):
 *   1. C:\windows\system32\services.exe runs in session 0 and is the parent of every svchost.exe, the same in Toolhelp,
 *      NtQuerySystemInformation(SystemProcessInformation) and Win32_Process (bug: no services.exe, every svchost.exe's
 *      ParentProcessId 0). Started by a program, it only ends (no second SCM). "restart": services.exe was killed after
 *      the last run: running again, in session 0.
 *   2. Win32_Process.ExecutablePath folds doubled separators as Windows names images (bug: Steam's "AION2//Aion2" was
 *      "AION2\\Aion2"); the CommandLine keeps what the creator passed.
 *   3. Win32_VideoController names the adapter as SetupDi and EnumDisplayDevices do: PNPDeviceID SetupDi's instance ID,
 *      DriverVersion its DEVPKEY_Device_DriverVersion, Name EnumDisplayDevices' DeviceString (bug: invented name,
 *      SUBSYS_00000000&REV_00, 31.0.101.0).
 *   4. Win32_PhysicalMemory has a Manufacturer and a PartNumber (bug: both "").
 */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <tlhelp32.h>
#include <setupapi.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG NextEntryOffset, NumberOfThreads;
    LONGLONG WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LONGLONG CreateTime, UserTime, KernelTime;
    USTR_ ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
    ULONG HandleCount, SessionId;
} SPI_;
typedef LONG (NTAPI *NtQSI_t)(ULONG, void *, ULONG, ULONG *);

static IWbemServices *wmi;
static BSTR wql;

static IEnumWbemClassObject *query(const WCHAR *q)
{
    IEnumWbemClassObject *en = NULL;
    BSTR qs = SysAllocString(q);
    HRESULT hr = IWbemServices_ExecQuery(wmi, wql, qs, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(qs);
    return SUCCEEDED(hr) ? en : NULL;
}
static IWbemClassObject *next(IEnumWbemClassObject *en)
{
    IWbemClassObject *o = NULL; ULONG n = 0;
    return en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &n) == S_OK && n == 1 ? o : NULL;
}
static DWORD get_u32(IWbemClassObject *o, const WCHAR *name)
{
    VARIANT v; VariantInit(&v);
    DWORD r = IWbemClassObject_Get(o, name, 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 ? (DWORD)V_I4(&v) : 0xFFFFFFFFu;
    VariantClear(&v);
    return r;
}
/* a string property into buf ("" for NULL or another type) */
static WCHAR *get_str(IWbemClassObject *o, const WCHAR *name, WCHAR *buf, size_t n)
{
    VARIANT v; VariantInit(&v);
    buf[0] = 0;
    if (IWbemClassObject_Get(o, name, 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)) lstrcpynW(buf, V_BSTR(&v), (int)n);
    VariantClear(&v);
    return buf;
}

/* ---- 1. services.exe and the svchost.exe hosts ---- */
/* C:\windows\system32\<exe>, or SysWOW64's under titania32 (its runtime runs the 32-bit host image) */
static int sys_image(const WCHAR *path, const WCHAR *exe)
{
    WCHAR a[MAX_PATH], b[MAX_PATH];
    swprintf(a, MAX_PATH, L"C:\\windows\\system32\\%ls", exe);
    swprintf(b, MAX_PATH, L"C:\\windows\\SysWOW64\\%ls", exe);
    return !_wcsicmp(path, a) || !_wcsicmp(path, b);
}
static DWORD services_pid(void)
{
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = { sizeof pe };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (!_wcsicmp(pe.szExeFile, L"services.exe")) { CHECK(!pid); pid = pe.th32ProcessID; }   /* one */
    CloseHandle(snap);
    return pid;
}
static void test_services(int restart)
{
    DWORD me = GetCurrentProcessId(), svc = services_pid(), sess = 99, hosts = 0;
    CHECK(svc && svc != me);
    CHECK(ProcessIdToSessionId(svc, &sess) && sess == 0);
    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, svc);
    WCHAR img[MAX_PATH]; DWORD il = MAX_PATH;
    CHECK(ph && QueryFullProcessImageNameW(ph, 0, img, &il) && sys_image(img, L"services.exe"));
    if (ph) CloseHandle(ph);

    /* Toolhelp: services.exe not ours, each svchost.exe its child */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = { sizeof pe };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (pe.th32ProcessID == svc) CHECK(pe.th32ParentProcessID != me && pe.th32ParentProcessID != svc);
        if (_wcsicmp(pe.szExeFile, L"svchost.exe")) continue;
        hosts++;
        if (restart) CHECK(pe.th32ParentProcessID && pe.th32ParentProcessID != me);   /* (the hosts outlived their parent) */
        else if (pe.th32ParentProcessID != svc) { printf("FAIL Toolhelp: svchost.exe %lu parent %lu, services.exe %lu\n", pe.th32ProcessID, pe.th32ParentProcessID, svc); fails++; }
    }
    CloseHandle(snap);
    CHECK(hosts >= 7);   /* one per standard svchost group */

    /* NtQuerySystemInformation(5): the same parents and sessions */
    NtQSI_t nq = (NtQSI_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    ULONG len = 1 << 20; BYTE *buf = (BYTE *)malloc(len);
    int seen_svc = 0, seen_hosts = 0;
    if (nq && buf && nq(5, buf, len, &len) == 0) {
        for (SPI_ *p = (SPI_ *)buf;; p = (SPI_ *)((BYTE *)p + p->NextEntryOffset)) {
            DWORD pid = (DWORD)(ULONG_PTR)p->UniqueProcessId, pp = (DWORD)(ULONG_PTR)p->InheritedFromUniqueProcessId;
            WCHAR name[MAX_PATH] = L"";
            if (p->ImageName.Buffer) lstrcpynW(name, p->ImageName.Buffer, min(MAX_PATH, p->ImageName.Length / 2 + 1));
            if (pid == svc) { seen_svc++; CHECK(p->SessionId == 0 && !_wcsicmp(name, L"services.exe") && pp != me); }
            if (!_wcsicmp(name, L"svchost.exe")) {
                seen_hosts++;
                CHECK(p->SessionId == 0);
                if (!restart && pp != svc) { printf("FAIL cls 5: svchost.exe %lu parent %lu, services.exe %lu\n", pid, pp, svc); fails++; }
            }
            if (!p->NextEntryOffset) break;
        }
    } else CHECK(!"NtQuerySystemInformation(SystemProcessInformation)");
    free(buf);
    CHECK(seen_svc == 1 && seen_hosts == (int)hosts);

    /* Win32_Process (bb64.dll's query) */
    IEnumWbemClassObject *en = query(L"SELECT ParentProcessId, ProcessId, SessionId, Name, ExecutablePath, CommandLine, Description FROM Win32_Process");
    CHECK(en != NULL);
    int wmi_svc = 0, wmi_hosts = 0;
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o)) {
        WCHAR name[MAX_PATH], path[MAX_PATH], cmd[512];
        get_str(o, L"Name", name, MAX_PATH); get_str(o, L"ExecutablePath", path, MAX_PATH); get_str(o, L"CommandLine", cmd, 512);
        DWORD pid = get_u32(o, L"ProcessId"), pp = get_u32(o, L"ParentProcessId"), s = get_u32(o, L"SessionId");
        if (!_wcsicmp(name, L"services.exe")) {
            wmi_svc++;
            CHECK(pid == svc && s == 0 && pp != me);
            CHECK(sys_image(path, L"services.exe") && sys_image(cmd, L"services.exe"));
        }
        if (!_wcsicmp(name, L"svchost.exe")) {
            wmi_hosts++;
            CHECK(s == 0 && sys_image(path, L"svchost.exe"));
            if (!restart && pp != svc) { printf("FAIL Win32_Process: svchost.exe %lu parent %lu, services.exe %lu\n", pid, pp, svc); fails++; }
        }
    }
    if (en) IEnumWbemClassObject_Release(en);
    CHECK(wmi_svc == 1 && wmi_hosts == (int)hosts);
}

/* a program starting services.exe: it ends at once, unsuccessfully (no second SCM, no hang), also with the marker of
 * the SCM's own start in its environment */
static void test_services_misuse(void)
{
    for (int i = 0; i < 2; i++) {
        WCHAR cmd[] = L"C:\\windows\\system32\\services.exe";
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        WCHAR env[] = L"TITANIA_SERVICE=services\0TITANIA_SERVICE_LOCKFD=3\0";
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, i ? env : NULL, NULL, &si, &pi);
        CHECK(ok);
        if (!ok) continue;
        DWORD code = 0;
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code != 0 && code != STILL_ACTIVE);
        if (code == STILL_ACTIVE) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* ---- 2. ExecutablePath of an image started through a doubled separator ---- */
static void test_image_path(void)
{
    WCHAR self[MAX_PATH], dbl[MAX_PATH + 8], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR *slash = wcsrchr(self, L'\\');
    CHECK(slash != NULL);
    if (!slash) return;
    swprintf(dbl, MAX_PATH + 8, L"%.*ls\\\\%ls", (int)(slash - self), self, slash + 1);   /* dir\\wave_1075....exe */
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" sleep", dbl);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessW(dbl, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    WCHAR q[128], path[MAX_PATH] = L"", line[MAX_PATH + 32] = L"";
    swprintf(q, 128, L"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId = %lu", pi.dwProcessId);
    for (int i = 0; i < 50 && !path[0]; i++) {   /* (listed by CreateProcess already; its own entry replaces that one) */
        IEnumWbemClassObject *en = query(q);
        IWbemClassObject *o = next(en);
        if (o) { get_str(o, L"ExecutablePath", path, MAX_PATH); get_str(o, L"CommandLine", line, MAX_PATH + 32); IWbemClassObject_Release(o); }
        if (en) IEnumWbemClassObject_Release(en);
        if (!path[0]) Sleep(100);
    }
    if (_wcsicmp(path, self)) { printf("FAIL ExecutablePath '%ls', want '%ls'\n", path, self); fails++; }
    CHECK(!wcscmp(line, cmd));
    WCHAR img[MAX_PATH]; DWORD il = MAX_PATH;
    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(ph && QueryFullProcessImageNameW(ph, 0, img, &il) && !_wcsicmp(img, self));
    if (ph) CloseHandle(ph);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

/* ---- 3. Win32_VideoController vs SetupDi and EnumDisplayDevices ---- */
static const GUID DISPLAY_CLASS = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const DEVPROPKEY DRIVER_VERSION = { { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }, 3 };
static void test_video(void)
{
    WCHAR inst[512] = L"", drv[128] = L"";
    HDEVINFO set = SetupDiGetClassDevsW(&DISPLAY_CLASS, NULL, NULL, DIGCF_PRESENT);
    CHECK(set != INVALID_HANDLE_VALUE);
    SP_DEVINFO_DATA dd = { sizeof dd };
    if (set != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInfo(set, 0, &dd)) {
        CHECK(SetupDiGetDeviceInstanceIdW(set, &dd, inst, 512, NULL));
        DEVPROPTYPE t = 0;
        CHECK(SetupDiGetDevicePropertyW(set, &dd, &DRIVER_VERSION, &t, (BYTE *)drv, sizeof drv, NULL, 0) && t == DEVPROP_TYPE_STRING);
    } else CHECK(!"a display adapter in SetupDi");
    if (set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(set);
    DISPLAY_DEVICEW edd = { sizeof edd };
    BOOL have_edd = EnumDisplayDevicesW(NULL, 0, &edd, 0);

    IEnumWbemClassObject *en = query(L"SELECT Name, DriverVersion, PNPDeviceID, AdapterRAM, CurrentNumberOfColors, MaxRefreshRate, CurrentRefreshRate FROM Win32_VideoController");
    IWbemClassObject *o = next(en);
    CHECK(o != NULL);
    if (o) {
        WCHAR name[256], pnp[512], ver[128];
        get_str(o, L"Name", name, 256); get_str(o, L"PNPDeviceID", pnp, 512); get_str(o, L"DriverVersion", ver, 128);
        if (_wcsicmp(pnp, inst)) { printf("FAIL PNPDeviceID '%ls', SetupDi '%ls'\n", pnp, inst); fails++; }
        if (wcscmp(ver, drv)) { printf("FAIL DriverVersion '%ls', SetupDi '%ls'\n", ver, drv); fails++; }
        if (have_edd) {
            CHECK(!wcscmp(name, edd.DeviceString));
            CHECK(!_wcsnicmp(pnp, edd.DeviceID, wcslen(edd.DeviceID)) && pnp[wcslen(edd.DeviceID)] == L'\\');
        }
        CHECK(name[0]);
        IWbemClassObject_Release(o);
    }
    if (en) IEnumWbemClassObject_Release(en);
}

/* ---- 4. Win32_PhysicalMemory ---- */
static void test_memory(void)
{
    IEnumWbemClassObject *en = query(L"SELECT Manufacturer, SerialNumber, PartNumber, Capacity, DeviceLocator, Tag FROM Win32_PhysicalMemory");
    int n = 0;
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o), n++) {
        WCHAR mfg[128], part[128], tag[64], loc[64];
        get_str(o, L"Manufacturer", mfg, 128); get_str(o, L"PartNumber", part, 128); get_str(o, L"Tag", tag, 64); get_str(o, L"DeviceLocator", loc, 64);
        CHECK(mfg[0] && part[0] && loc[0]);
        WCHAR want[64]; swprintf(want, 64, L"Physical Memory %d", n);
        CHECK(!wcscmp(tag, want));
    }
    if (en) IEnumWbemClassObject_Release(en);
    CHECK(n >= 1);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "sleep")) { Sleep(30000); return 0; }
    int restart = argc > 1 && !strcmp(argv[1], "restart");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    wql = SysAllocString(L"WQL");
    CHECK(loc && SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &wmi)) && wmi);
    SysFreeString(ns);
    if (wmi) {
        test_services(restart);
        if (!restart) {
            test_services_misuse();
            test_image_path();
            test_video();
            test_memory();
        }
        IWbemServices_Release(wmi);
    }
    if (loc) IWbemLocator_Release(loc);
    SysFreeString(wql);
    CoUninitialize();
    if (!fails) printf(restart ? "WAVE_1075 RESTART PASS\n" : "WAVE_1075 PASS\n");
    return fails ? 1 : 0;
}
