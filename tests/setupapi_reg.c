/* tests/setupapi.c: a COM-server-like DLL for regsvr32.exe and INF RegisterDlls. DllRegisterServer and
 * DllUnregisterServer set and delete HKCU\Software\TitaniaSetupapiTest "reg"; DllInstall records its arguments
 * in "install" ("1:cmdline" / "0:cmdline"); with "fail" in HKCU\Software\TitaniaSetupapiTest, DllRegisterServer
 * returns E_FAIL; on a thread without a COM apartment, CO_E_NOTINITIALIZED. */
#include <windows.h>
#include <objbase.h>

static HKEY key(void)
{
    HKEY k = NULL;
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    return k;
}
__declspec(dllexport) HRESULT WINAPI DllRegisterServer(void)
{
    APTTYPE at;
    APTTYPEQUALIFIER aq;
    if (CoGetApartmentType(&at, &aq) != S_OK) return CO_E_NOTINITIALIZED;   /* who calls this has initialised COM */
    HKEY k = key();
    DWORD one = 1;
    if (!RegQueryValueExA(k, "fail", NULL, NULL, NULL, NULL)) { RegCloseKey(k); return E_FAIL; }
    RegSetValueExA(k, "reg", 0, REG_DWORD, (BYTE *)&one, 4);
    RegCloseKey(k);
    return S_OK;
}
__declspec(dllexport) HRESULT WINAPI DllUnregisterServer(void)
{
    HKEY k = key();
    RegDeleteValueA(k, "reg");
    RegCloseKey(k);
    return S_OK;
}
__declspec(dllexport) HRESULT WINAPI DllInstall(BOOL install, const WCHAR *cmd)
{
    HKEY k = key();
    WCHAR b[256] = { install ? L'1' : L'0', L':', 0 };
    lstrcpynW(b + 2, cmd ? cmd : L"(null)", 250);
    RegSetValueExW(k, L"install", 0, REG_SZ, (BYTE *)b, (lstrlenW(b) + 1) * 2);
    RegCloseKey(k);
    return S_OK;
}
