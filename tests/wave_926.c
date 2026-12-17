/* Wave 926: AION 2 / Proton allow-path parity:
 *   1. Standard HKLM/HKCU\Software\Wine registry keys (both 64-bit and 32-bit WoW64 views)
 *      consistent with exposed ntdll!wine_get_version.
 *   2. Lazy-spawned session-0 service host (svchost.exe) reports a consistent pre-game CreateTime
 *      strictly older than the current user-session process across ALL 3 readers:
 *      NtQuerySystemInformation(5), GetProcessTimes, and WMI Win32_Process.CreationDate.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <wbemcli.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *qsi_t)(ULONG, void *, ULONG, ULONG *);

static uint64_t ft_to_u64(FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

static int64_t days_from_civil(int y, int m, int d)
{
    y -= (m <= 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (unsigned)(m + (m > 2 ? -3 : 9)) + 2u) / 5u + (unsigned)d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static int parse_dmtf_utc_us(const WCHAR *s, int64_t *out_us)
{
    if (!s || wcslen(s) != 25 || s[14] != L'.' || (s[21] != L'+' && s[21] != L'-')) return 0;
    for (int i = 0; i < 25; i++) {
        if (i == 14 || i == 21) continue;
        if (s[i] < L'0' || s[i] > L'9') return 0;
    }
    int Y = 0, M = 0, D = 0, h = 0, m = 0, sec = 0, off = 0;
    int64_t usec = 0;
    for (int i = 0; i < 4; i++) Y = Y * 10 + (s[i] - L'0');
    M = (s[4] - L'0') * 10 + (s[5] - L'0');
    D = (s[6] - L'0') * 10 + (s[7] - L'0');
    h = (s[8] - L'0') * 10 + (s[9] - L'0');
    m = (s[10] - L'0') * 10 + (s[11] - L'0');
    sec = (s[12] - L'0') * 10 + (s[13] - L'0');
    for (int i = 15; i < 21; i++) usec = usec * 10 + (s[i] - L'0');
    for (int i = 22; i < 25; i++) off = off * 10 + (s[i] - L'0');
    if (Y < 2000 || M < 1 || M > 12 || D < 1 || D > 31 || h > 23 || m > 59 || sec > 60) return 0;
    int64_t local_sec = days_from_civil(Y, M, D) * 86400LL + h * 3600LL + m * 60LL + sec;
    int64_t utc_sec = local_sec - (s[21] == L'+' ? (int64_t)off : -(int64_t)off) * 60LL;
    *out_us = utc_sec * 1000000LL + usec;
    return 1;
}

static uint64_t spi_create_time(DWORD pid, DWORD *out_ppid, DWORD *out_session)
{
    qsi_t qsi = (qsi_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    static BYTE buf[1 << 20];
    ULONG got = 0;
    if (!qsi || qsi(5, buf, sizeof buf, &got) != 0) return 0;
    const size_t pid_off = sizeof(void *) == 8 ? 0x50 : 0x44;
    const size_t ppid_off = sizeof(void *) == 8 ? 0x58 : 0x48;
    const size_t sess_off = sizeof(void *) == 8 ? 0x64 : 0x50;
    for (ULONG off = 0;;) {
        ULONG next = 0;
        ULONG_PTR id = 0, ppid = 0;
        ULONG sess = 0;
        uint64_t ct = 0;
        memcpy(&next, buf + off, 4);
        memcpy(&id, buf + off + pid_off, sizeof id);
        memcpy(&ppid, buf + off + ppid_off, sizeof ppid);
        memcpy(&sess, buf + off + sess_off, sizeof sess);
        memcpy(&ct, buf + off + 0x20, sizeof ct);
        if ((DWORD)id == pid) {
            if (out_ppid) *out_ppid = (DWORD)ppid;
            if (out_session) *out_session = sess;
            return ct;
        }
        if (!next) return 0;
        off += next;
    }
}

static void test_wine_registry_keys(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    const char *(CDECL *wine_ver)(void) = (void *)GetProcAddress(ntdll, "wine_get_version");
    CHECK(wine_ver != NULL && wine_ver()[0] != '\0');

    HKEY k = NULL;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wine", 0, KEY_READ, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wine\\DllOverrides", 0, KEY_READ, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wine\\Debug", 0, KEY_READ, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }

    DWORD dpi = 0, sz = sizeof dpi, type = 0;
    CHECK(RegGetValueA(HKEY_CURRENT_USER, "Software\\Wine\\Fonts", "LogPixels", RRF_RT_REG_DWORD, &type, &dpi, &sz) == ERROR_SUCCESS &&
          dpi == 96);
}

static void test_svchost_create_time(void)
{
    /* Ensure our real /proc start time is strictly older than the lazy-spawned svchost.exe */
    Sleep(50);

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    if (!scm) return;

    DWORD need = 0, cnt = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, NULL, 0, &need, &cnt, NULL, NULL);
    ENUM_SERVICE_STATUS_PROCESSW *svcs = need ? (ENUM_SERVICE_STATUS_PROCESSW *)malloc(need) : NULL;
    CHECK(svcs && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, (BYTE *)svcs, need, &need, &cnt, NULL, NULL));

    DWORD svc_pid = 0;
    for (DWORD i = 0; svcs && i < cnt; i++) {
        if (svcs[i].ServiceStatusProcess.dwProcessId) {
            svc_pid = svcs[i].ServiceStatusProcess.dwProcessId;
            break;
        }
    }
    free(svcs);
    CloseServiceHandle(scm);

    DWORD self_pid = GetCurrentProcessId();
    CHECK(svc_pid != 0 && svc_pid != self_pid);
    if (!svc_pid) return;

    /* 1. NtQuerySystemInformation(5) immediately after lazy spawn */
    DWORD svc_ppid = 999, svc_sess = 999;
    uint64_t self_spi = spi_create_time(self_pid, NULL, NULL);
    uint64_t svc_spi = spi_create_time(svc_pid, &svc_ppid, &svc_sess);
    CHECK(self_spi > 116444736000000000ULL);
    CHECK(svc_spi > 116444736000000000ULL);
    CHECK(svc_spi < self_spi);
    CHECK(svc_ppid != 0 && svc_ppid != self_pid && svc_sess == 0);   /* services.exe's child, in session 0 */

    /* 2. GetProcessTimes matches NtQuerySystemInformation(5) to the exact tick */
    FILETIME sc, se, sk, su, mc, me, mk, mu;
    CHECK(GetProcessTimes(GetCurrentProcess(), &mc, &me, &mk, &mu));
    uint64_t self_gpt = ft_to_u64(mc);
    CHECK(self_gpt == self_spi);

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, svc_pid);
    CHECK(hp != NULL);
    uint64_t svc_gpt = 0;
    if (hp) {
        CHECK(GetProcessTimes(hp, &sc, &se, &sk, &su));
        svc_gpt = ft_to_u64(sc);
        CHECK(svc_gpt == svc_spi);
        CHECK(svc_gpt < self_gpt);
        CloseHandle(hp);
    }

    /* 3. WMI Win32_Process.CreationDate agrees with the same FILETIME */
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    IWbemServices *wsvc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        CHECK(SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &wsvc)) && wsvc);
        SysFreeString(ns);
        IWbemLocator_Release(loc);
    }
    if (wsvc) {
        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT ProcessId, ParentProcessId, SessionId, CreationDate FROM Win32_Process");
        IEnumWbemClassObject *en = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(wsvc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en);
        SysFreeString(q);
        SysFreeString(lang);

        int64_t self_wmi_us = 0, svc_wmi_us = 0;
        int got_self = 0, got_svc = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *obj = NULL;
                ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) != S_OK || !got || !obj) break;
                VARIANT vpid, vcdate;
                VariantInit(&vpid); VariantInit(&vcdate);
                CIMTYPE ct = 0;
                if (IWbemClassObject_Get(obj, L"ProcessId", 0, &vpid, NULL, NULL) == S_OK && V_VT(&vpid) == VT_I4 &&
                    IWbemClassObject_Get(obj, L"CreationDate", 0, &vcdate, &ct, NULL) == S_OK &&
                    V_VT(&vcdate) == VT_BSTR && ct == CIM_DATETIME) {
                    DWORD pid = (DWORD)V_I4(&vpid);
                    int64_t us = 0;
                    if (pid == self_pid) {
                        CHECK(parse_dmtf_utc_us(V_BSTR(&vcdate), &us));
                        self_wmi_us = us;
                        got_self = 1;
                    } else if (pid == svc_pid) {
                        CHECK(parse_dmtf_utc_us(V_BSTR(&vcdate), &us));
                        svc_wmi_us = us;
                        got_svc = 1;
                    }
                }
                VariantClear(&vpid); VariantClear(&vcdate);
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(got_self && got_svc);
        if (got_self && got_svc) {
            int64_t expect_self_us = (int64_t)((self_spi - 116444736000000000ULL) / 10ULL);
            int64_t expect_svc_us = (int64_t)((svc_spi - 116444736000000000ULL) / 10ULL);
            CHECK(self_wmi_us == expect_self_us);
            CHECK(svc_wmi_us == expect_svc_us);
            CHECK(svc_wmi_us < self_wmi_us);
        }
        IWbemServices_Release(wsvc);
    }
    CoUninitialize();

    /* 4. Stability after svchost.exe finishes its own proclist self-registration */
    Sleep(100);
    uint64_t svc_spi_after = spi_create_time(svc_pid, NULL, NULL);
    CHECK(svc_spi_after == svc_spi);
}

int main(void)
{
    test_wine_registry_keys();
    test_svchost_create_time();
    if (fails) { printf("WAVE_926 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_926 OK\n");
    return 0;
}
