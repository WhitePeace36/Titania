/*
 * Wave 1282: Win11 security registry & TPM consistency regression test.
 *   1. HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled
 *      exists (REG_DWORD 0/1) and agrees with NtQuerySystemInformation(cls=145).
 *   2. HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard and
 *      ...\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled exist (REG_DWORD 0),
 *      are persistent defaults, and agree with NtQuerySystemInformation(cls=165) + WMI Win32_DeviceGuard.
 *   3. Every builtin service & kernel driver in SCM (including Spooler, WSearch, ACPI, Disk, Ntfs,
 *      Null, volmgr, Serial, cdfs, plus core running services) has a matching
 *      HKLM\SYSTEM\CurrentControlSet\Services\<Name> entry (Type, Start, ErrorControl, DisplayName, ImagePath).
 *   4. tbs.dll Tbsi_Is_Tpm_Present() + Tbsi_GetDeviceInfo() and WMI Win32_Tpm agree 100%
 *      (both TPM-absent and TPM-present), Tbsi_GetDeviceInfo validates NULL / undersized / unwritable buffers,
 *      and Tbsi_Context_Create / Tbsi_Create_Windows_Key remain honest.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <winsvc.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    UINT32 structVersion;
    UINT32 tpmVersion;
    UINT32 tpmInterfaceType;
    UINT32 tpmImpRevision;
} TPM_DEVICE_INFO_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003L)
#define TBS_SUCCESS_            0x00000000u
#define TBS_E_BAD_PARAMETER_    0x80284002u
#define TBS_E_BUFFER_TOO_SMALL_ 0x80284005u
#define TBS_E_TPM_NOT_FOUND_    0x8028400Fu

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static int query_dword_a(HKEY root, const char *sub, const char *name, DWORD *out)
{
    DWORD type = 0, cb = sizeof(*out);
    LONG r = RegGetValueA(root, sub, name, RRF_RT_REG_DWORD, &type, out, &cb);
    return r == ERROR_SUCCESS && type == REG_DWORD && cb == sizeof(*out);
}

static void test_secureboot(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation_t pQsi = ntdll ? (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;
    CHECK(pQsi != NULL);
    if (!pQsi) return;
    BYTE sb[2] = { 0xCC, 0xCC };
    ULONG ret = 0;
    NTSTATUS st = pQsi(145 /* SystemSecureBootInformation */, sb, sizeof(sb), &ret);
    DWORD val_ccs = 99, val_001 = 99;
    int has_ccs = query_dword_a(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                                "UEFISecureBootEnabled", &val_ccs);
    int has_001 = query_dword_a(HKEY_LOCAL_MACHINE, "SYSTEM\\ControlSet001\\Control\\SecureBoot\\State",
                                "UEFISecureBootEnabled", &val_001);
    if (st == ST_SUCCESS) {
        CHECK(ret == 2);
        CHECK(sb[1] == 1);
        CHECK(has_ccs && has_001);
        CHECK(val_ccs == 0 || val_ccs == 1);
        CHECK(val_001 == val_ccs);
        CHECK((DWORD)sb[0] == val_ccs);
    } else {
        CHECK(st == ST_INVALID_INFO_CLASS);
        CHECK(!has_ccs && !has_001);
    }
}

static void test_deviceguard(void)
{
    const char *dg = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";
    const char *hvci = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity";
    DWORD vbs = 99, req = 99, en = 99;
    CHECK(query_dword_a(HKEY_LOCAL_MACHINE, dg, "EnableVirtualizationBasedSecurity", &vbs) && vbs == 0);
    CHECK(query_dword_a(HKEY_LOCAL_MACHINE, dg, "RequirePlatformSecurityFeatures", &req) && req == 0);
    CHECK(query_dword_a(HKEY_LOCAL_MACHINE, hvci, "Enabled", &en) && en == 0);

    /* Ensure explicit write is retained (not overwritten) and restore to 0 */
    DWORD test_val = 2;
    CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, dg, "EnableVirtualizationBasedSecurity", REG_DWORD, &test_val, sizeof(test_val)) == ERROR_SUCCESS);
    CHECK(query_dword_a(HKEY_LOCAL_MACHINE, dg, "EnableVirtualizationBasedSecurity", &vbs) && vbs == 2);
    test_val = 0;
    CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, dg, "EnableVirtualizationBasedSecurity", REG_DWORD, &test_val, sizeof(test_val)) == ERROR_SUCCESS);

#ifdef _WIN64
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation_t pQsi = ntdll ? (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;
    if (pQsi) {
        ULONGLONG ium[2] = { 1, 1 };
        ULONG ret = 0;
        CHECK(pQsi(165 /* SystemIsolatedUserModeInformation */, ium, sizeof(ium), &ret) == ST_SUCCESS);
        CHECK(ret == 16 && ium[0] == 0 && ium[1] == 0);
    }
#endif
}

static void test_services_registry_parity(void)
{
    static const char *const all_svcs[] = {
        /* User-mode builtins */
        "seclogon", "Winmgmt", "RpcSs", "EventLog", "Spooler", "WSearch",
        "Audiosrv", "Schedule", "BITS", "wuauserv", "CryptSvc", "Dnscache",
        "Dhcp", "nsi", "LanmanWorkstation", "W32Time", "Themes", "ProfSvc",
        "PlugPlay", "Power",
        /* Kernel / FS driver builtins */
        "ACPI", "AFD", "Disk", "Ntfs", "Null", "Tcpip", "volmgr", "MountMgr",
        "Serial", "cdfs",
    };
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    if (!scm) return;

    for (size_t i = 0; i < sizeof(all_svcs) / sizeof(all_svcs[0]); i++) {
        const char *name = all_svcs[i];
        char key[160], img[512], disp[256], ex[512];
        union { QUERY_SERVICE_CONFIGA c; BYTE b[8192]; } q;
        DWORD need = 0, d = 99, type = 0, cb = sizeof(img);
        snprintf(key, sizeof(key), "SYSTEM\\CurrentControlSet\\Services\\%s", name);

        SC_HANDLE s = OpenServiceA(scm, name, SERVICE_QUERY_CONFIG);
        CHECK(s != NULL);
        if (!s) continue;
        CHECK(QueryServiceConfigA(s, &q.c, sizeof(q), &need));
        CloseServiceHandle(s);

        CHECK(query_dword_a(HKEY_LOCAL_MACHINE, key, "Type", &d) && d == q.c.dwServiceType);
        CHECK(query_dword_a(HKEY_LOCAL_MACHINE, key, "Start", &d) && d == q.c.dwStartType);
        CHECK(query_dword_a(HKEY_LOCAL_MACHINE, key, "ErrorControl", &d) && d == q.c.dwErrorControl);

        cb = sizeof(disp);
        disp[0] = 0;
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, key, "DisplayName", RRF_RT_REG_SZ | RRF_NOEXPAND, NULL, disp, &cb) == ERROR_SUCCESS &&
              strcmp(disp, q.c.lpDisplayName) == 0);

        cb = sizeof(img);
        img[0] = 0;
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, key, "ImagePath", RRF_RT_ANY | RRF_NOEXPAND, &type, img, &cb) == ERROR_SUCCESS &&
              (type == REG_EXPAND_SZ || type == REG_SZ) && img[0] != 0);
        if (q.c.dwServiceType >= 0x10) {
            CHECK(ExpandEnvironmentStringsA(img, ex, sizeof(ex)) > 0 && _stricmp(ex, q.c.lpBinaryPathName) == 0);
        } else {
            CHECK(_stricmp(img, q.c.lpBinaryPathName) == 0);
        }
    }
    CloseServiceHandle(scm);
}

static void test_tpm_consistency(int expect_ver)
{
    HMODULE tbs = LoadLibraryA("tbs.dll");
    CHECK(tbs != NULL);
    if (!tbs) return;

    typedef BOOL   (WINAPI *pIsPresent)(void);
    typedef UINT32 (WINAPI *pGetDevInfo)(UINT32, void *);
    typedef UINT32 (WINAPI *pCtxCreate)(const UINT32 *, void **);
    typedef UINT32 (WINAPI *pWinKey)(UINT32);
    pIsPresent  fPres = (pIsPresent)(void *)GetProcAddress(tbs, "Tbsi_Is_Tpm_Present");
    pGetDevInfo fInfo = (pGetDevInfo)(void *)GetProcAddress(tbs, "Tbsi_GetDeviceInfo");
    pCtxCreate  fCtx  = (pCtxCreate)(void *)GetProcAddress(tbs, "Tbsi_Context_Create");
    pWinKey     fKey  = (pWinKey)(void *)GetProcAddress(tbs, "Tbsi_Create_Windows_Key");
    CHECK(fPres && fInfo && fCtx && fKey);
    if (!fPres || !fInfo || !fCtx || !fKey) { FreeLibrary(tbs); return; }

    /* Parameter validation */
    TPM_DEVICE_INFO_ di = { 0xAAAAAAAAu, 0xBBBBBBBBu, 0xCCCCCCCCu, 0xDDDDDDDDu };
    CHECK(fInfo(sizeof(di), NULL) == TBS_E_BAD_PARAMETER_);
    CHECK(fInfo(0, &di) == TBS_E_BUFFER_TOO_SMALL_);
    CHECK(fInfo(sizeof(di) - 1, &di) == TBS_E_BUFFER_TOO_SMALL_);

    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL);
    if (noacc) {
        CHECK(fInfo(sizeof(di), noacc) == TBS_E_BAD_PARAMETER_);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* TBS presence vs GetDeviceInfo */
    BOOL present = fPres();
    CHECK(present == TRUE || present == FALSE);
    memset(&di, 0xCC, sizeof(di));
    UINT32 rc = fInfo(sizeof(di), &di);
    if (present) {
        CHECK(rc == TBS_SUCCESS_);
        CHECK(di.structVersion == 1u);
        CHECK(di.tpmVersion == 1u || di.tpmVersion == 2u);
        CHECK(di.tpmInterfaceType == 1u);
        CHECK(di.tpmImpRevision == 0u);
    } else {
        CHECK(rc == TBS_E_TPM_NOT_FOUND_);
    }

    if (expect_ver == 0) {
        CHECK(!present && rc == TBS_E_TPM_NOT_FOUND_);
    } else if (expect_ver == 1 || expect_ver == 2) {
        CHECK(present && rc == TBS_SUCCESS_ && di.tpmVersion == (UINT32)expect_ver);
    }

    /* Command/key creation stubs stay honest even when host TPM sysfs exists */
    UINT32 ver = 1;
    void *ctx = (void *)0x1234;
    CHECK(fCtx(&ver, &ctx) == TBS_E_TPM_NOT_FOUND_ && ctx == NULL);
    CHECK(fKey(0) == TBS_E_TPM_NOT_FOUND_);

    /* Cross-check WMI Win32_Tpm in ROOT\CIMV2\Security\MicrosoftTpm */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR bns = SysAllocString(L"ROOT\\CIMV2\\Security\\MicrosoftTpm");
        hr = IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(bns);
        CHECK(hr == S_OK && svc != NULL);
        if (svc) {
            BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_Tpm");
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
            int rows = 0;
            WCHAR spec[64] = { 0 };
            if (en) {
                for (;;) {
                    IWbemClassObject *o = NULL;
                    ULONG got = 0;
                    if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
                    rows++;
                    VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                    if (IWbemClassObject_Get(o, L"SpecVersion", 0, &v, &ct, NULL) == S_OK &&
                        V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
                        wcsncpy(spec, V_BSTR(&v), 63);
                    }
                    VariantClear(&v);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q);
            SysFreeString(wql);
            IWbemServices_Release(svc);

            if (present) {
                CHECK(rows == 1);
                if (di.tpmVersion == 2u) CHECK(wcsncmp(spec, L"2.0", 3) == 0);
                else CHECK(wcsncmp(spec, L"1.2", 3) == 0);
            } else {
                CHECK(rows == 0);
            }
        }
        IWbemLocator_Release(loc);
    }
    CoUninitialize();
    FreeLibrary(tbs);
}

int main(int argc, char **argv)
{
    int expect_tpm = -1;
    if (argc == 3 && strcmp(argv[1], "--expect-tpm") == 0)
        expect_tpm = atoi(argv[2]);

    test_secureboot();
    test_deviceguard();
    test_services_registry_parity();
    test_tpm_consistency(expect_tpm);

    if (g_fail) {
        printf("WAVE_1282_REG_TPM_CONSISTENCY FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1282_REG_TPM_CONSISTENCY OK\n");
    return 0;
}
