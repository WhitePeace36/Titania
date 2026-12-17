/*
 * Wave 1069 (Black Ops 4 live run, 2026-12-17):
 *   1. SELECT on the WMI association classes ASSOCIATORS OF already knew (Win32_DiskDriveToDiskPartition,
 *      Win32_LogicalDiskToPartition, Win32_NetworkAdapterSetting) returns their instances with full CIM object paths
 *      in the reference properties (bug: WBEM_E_INVALID_CLASS, "wmi: unknown class").
 *   2. KUSER_SHARED_DATA MitigationPolicies (0x2D5) holds NXSupportPolicy = GetSystemDEPPolicy() and SharedDataFlags
 *      (0x2F0) the Windows flags, UAC elevation among them (bug: both 0).
 *   3. HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel has the values a fresh Windows has.
 *   "relay" (run_tests.sh under TITANIA_RELAY=1 + TITANIA_LOG): the dumping thread's own last calls survive busy
 *   sibling threads (bug: they flooded the shared 4096-slot ring and evicted them).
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

static WCHAR host[MAX_COMPUTERNAME_LENGTH + 1];

/* every instance of the query's class; *n the count. Returns ExecQuery's result. */
static HRESULT query_all(IWbemServices *svc, const WCHAR *wql, IWbemClassObject **objs, int cap, int *n)
{
    BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(wql);
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(lang); SysFreeString(q);
    *n = 0;
    if (FAILED(hr)) { CHECK(!en); return hr; }
    for (;;) {
        IWbemClassObject *o = NULL;
        ULONG got = 0;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || !got) break;
        if (*n < cap) objs[(*n)++] = o; else IWbemClassObject_Release(o);
    }
    IEnumWbemClassObject_Release(en);
    return hr;
}

/* prop is a CIM reference "\\HOST\root\cimv2:<cls_key>..." */
static int is_ref(IWbemClassObject *o, const WCHAR *prop, const WCHAR *cls_key)
{
    VARIANT v; CIMTYPE t = 0;
    VariantInit(&v);
    if (FAILED(IWbemClassObject_Get(o, prop, 0, &v, &t, NULL))) return 0;
    WCHAR want[256];
    _snwprintf(want, 256, L"\\\\%ls\\root\\cimv2:%ls", host, cls_key);
    want[255] = 0;
    int ok = t == CIM_REFERENCE && V_VT(&v) == VT_BSTR && !_wcsnicmp(V_BSTR(&v), want, wcslen(want));
    if (!ok) printf("  %ls = %ls (type %ld), want %ls...\n", prop, V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"?", (long)t, want);
    VariantClear(&v);
    return ok;
}

static void test_wmi_assoc_select(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc);
    if (!loc) return;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc);
    if (!svc) { IWbemLocator_Release(loc); return; }

    IWbemClassObject *objs[64];
    int nparts = 0, ndisks = 0, nlog = 0, nnic = 0, n = 0, i;
    CHECK(query_all(svc, L"SELECT * FROM Win32_DiskPartition", objs, 64, &nparts) == S_OK);
    for (i = 0; i < nparts; i++) IWbemClassObject_Release(objs[i]);
    CHECK(query_all(svc, L"SELECT * FROM Win32_LogicalDisk", objs, 64, &ndisks) == S_OK);
    for (i = 0; i < ndisks; i++) IWbemClassObject_Release(objs[i]);
    CHECK(query_all(svc, L"SELECT * FROM Win32_NetworkAdapterConfiguration", objs, 64, &nnic) == S_OK);
    for (i = 0; i < nnic; i++) IWbemClassObject_Release(objs[i]);

    /* BO4's exact queries */
    CHECK(query_all(svc, L"SELECT Antecedent, Dependent FROM Win32_DiskDriveToDiskPartition", objs, 64, &n) == S_OK);
    CHECK(n == nparts);   /* every partition sits on one drive */
    for (i = 0; i < n; i++) {
        CHECK(is_ref(objs[i], L"Antecedent", L"Win32_DiskDrive.DeviceID=\"\\\\\\\\.\\\\PHYSICALDRIVE"));
        CHECK(is_ref(objs[i], L"Dependent", L"Win32_DiskPartition.DeviceID=\"Disk #"));
        IWbemClassObject_Release(objs[i]);
    }
    CHECK(query_all(svc, L"SELECT Antecedent, Dependent FROM Win32_LogicalDiskToPartition", objs, 64, &nlog) == S_OK);
    CHECK(nparts == 0 || nlog >= 1);
    for (i = 0; i < nlog; i++) {
        CHECK(is_ref(objs[i], L"Antecedent", L"Win32_DiskPartition.DeviceID=\"Disk #"));
        CHECK(is_ref(objs[i], L"Dependent", L"Win32_LogicalDisk.DeviceID=\""));
        IWbemClassObject_Release(objs[i]);
    }
    /* the whole instance: StartingAddress <= EndingAddress (uint64 as BSTR) */
    CHECK(query_all(svc, L"SELECT * FROM Win32_LogicalDiskToPartition", objs, 64, &n) == S_OK && n == nlog);
    for (i = 0; i < n; i++) {
        VARIANT s, e; VariantInit(&s); VariantInit(&e);
        CHECK(SUCCEEDED(IWbemClassObject_Get(objs[i], L"StartingAddress", 0, &s, NULL, NULL)) && V_VT(&s) == VT_BSTR);
        CHECK(SUCCEEDED(IWbemClassObject_Get(objs[i], L"EndingAddress", 0, &e, NULL, NULL)) && V_VT(&e) == VT_BSTR);
        if (V_VT(&s) == VT_BSTR && V_VT(&e) == VT_BSTR) CHECK(_wcstoui64(V_BSTR(&s), NULL, 10) <= _wcstoui64(V_BSTR(&e), NULL, 10));
        VariantClear(&s); VariantClear(&e);
        IWbemClassObject_Release(objs[i]);
    }
    /* the sibling association: adapter <-> its configuration, one per adapter */
    CHECK(query_all(svc, L"SELECT Element, Setting FROM Win32_NetworkAdapterSetting", objs, 64, &n) == S_OK);
    CHECK(n == nnic);
    for (i = 0; i < n; i++) {
        CHECK(is_ref(objs[i], L"Element", L"Win32_NetworkAdapter.DeviceID=\""));
        CHECK(is_ref(objs[i], L"Setting", L"Win32_NetworkAdapterConfiguration.Index="));
        IWbemClassObject_Release(objs[i]);
    }
    /* WHERE on a reference: none matches a made-up path */
    CHECK(query_all(svc, L"SELECT * FROM Win32_DiskDriveToDiskPartition WHERE Antecedent = 'x'", objs, 64, &n) == S_OK && n == 0);
    /* failure: a class that does not exist */
    CHECK(query_all(svc, L"SELECT Antecedent FROM Win32_NoSuchDriveToPartition", objs, 64, &n) == (HRESULT)WBEM_E_INVALID_CLASS && n == 0);

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

typedef int (WINAPI *GetSystemDEPPolicy_t)(void);
static void test_kuser(void)
{
    const volatile BYTE *ku = (const volatile BYTE *)0x7FFE0000;
    GetSystemDEPPolicy_t gsdp = (GetSystemDEPPolicy_t)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetSystemDEPPolicy");
    BYTE mp = ku[0x2D5];
    ULONG flags = *(const volatile ULONG *)(ku + 0x2F0);
    CHECK((mp & 3) != 0);                      /* NXSupportPolicy: never AlwaysOff on x64 Windows 10/11 */
    CHECK(gsdp && (mp & 3) == (BYTE)gsdp());   /* kernel32 reads it from here */
    CHECK(flags != 0);
    CHECK(flags & 2);                          /* DbgElevationEnabled: UAC */
    if (fails) printf("  MitigationPolicies 0x%02x SharedDataFlags 0x%08lx\n", mp, flags);
}

static void test_kernel_key(void)
{
    HKEY k = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", 0, KEY_QUERY_VALUE, &k);
    CHECK(r == ERROR_SUCCESS && k);
    if (r) return;
    DWORD type = 0, v = 0xDEAD, cb = sizeof v;
    CHECK(RegQueryValueExW(k, L"ObCaseInsensitive", NULL, &type, (BYTE *)&v, &cb) == ERROR_SUCCESS && type == REG_DWORD && v == 1);
    v = 0xDEAD; cb = sizeof v;
    CHECK(RegQueryValueExW(k, L"KernelSEHOPEnabled", NULL, &type, (BYTE *)&v, &cb) == ERROR_SUCCESS && type == REG_DWORD && v == 0);
    v = 0; cb = sizeof v;
    CHECK(RegQueryValueExW(k, L"DpcWatchdogProfileOffset", NULL, &type, (BYTE *)&v, &cb) == ERROR_SUCCESS && type == REG_DWORD && v == 0x2710);
    WCHAR ms[512]; cb = sizeof ms;
    CHECK(RegQueryValueExW(k, L"ObUnsecureGlobalNames", NULL, &type, (BYTE *)ms, &cb) == ERROR_SUCCESS && type == REG_MULTI_SZ);
    if (type == REG_MULTI_SZ) {
        int seen = 0;
        for (const WCHAR *p = ms; *p && (BYTE *)p < (BYTE *)ms + cb; p += wcslen(p) + 1) seen |= !wcscmp(p, L"SharedPerfIPCBlock");
        CHECK(seen);
    }
    /* failure and misuse */
    cb = sizeof v;
    CHECK(RegQueryValueExW(k, L"NoSuchKernelValue1069", NULL, &type, (BYTE *)&v, &cb) == ERROR_FILE_NOT_FOUND);
    cb = 1;
    CHECK(RegQueryValueExW(k, L"DpcWatchdogProfileOffset", NULL, &type, (BYTE *)&v, &cb) == ERROR_MORE_DATA && cb == sizeof(DWORD));
    CHECK(RegQueryValueExW(k, L"DpcWatchdogProfileOffset", NULL, &type, (BYTE *)&v, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(RegSetValueExW(k, L"KernelSEHOPEnabled", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_ACCESS_DENIED);   /* KEY_QUERY_VALUE only */
    RegCloseKey(k);
}

static DWORD WINAPI spin(void *arg)
{
    for (int i = 0; i < 6000; i++) (void)GetVersion();
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "relay")) {
        /* the marker, then 12000 relayed calls on other threads (3x the shared ring), then a fastfail dump */
        (void)GetSystemDEPPolicy();
        HANDLE t[2];
        for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, spin, NULL, 0, NULL);
        WaitForMultipleObjects(2, t, TRUE, INFINITE);
#ifdef _WIN64
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "rcx");
#else
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "ecx");
#endif
        return 1;
    }
    DWORD hl = MAX_COMPUTERNAME_LENGTH + 1;
    CHECK(GetComputerNameW(host, &hl));
    test_wmi_assoc_select();
    test_kuser();
    test_kernel_key();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1069 OK\n");
    return 0;
}
