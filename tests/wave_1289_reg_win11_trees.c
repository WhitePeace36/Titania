/*
 * Wave 1289: Win11 volatile/dynamic registry trees & missing polish keys regression test:
 *   1. On-demand PnP HKLM\SYSTEM\CurrentControlSet\Enum\* BEFORE any SetupAPI/CfgMgr32 call
 *      (ACPI, PCI, STORAGE\Volume, SWD\MMDEVAPI, ROOT\BASICDISPLAY, ROOT\VOLMGR).
 *   2. Dynamic HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts from C:\Windows\Fonts.
 *   3. HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\ActiveTimeBias parity.
 *   4. Volatile HKCU\Volatile Environment & HKCU\...\Themes\Personalize.
 *   5. Volatile HKLM\BCD00000000 UEFI Boot Configuration Data tree.
 *   6. Win11 polish keys (CentralProcessor FeatureSet + Update Revision, DEVICEMAP KeyboardClass/
 *      PointerClass, Control\Terminal Server, NetworkProvider\Order, Lsa, Nls\Sorting\Versions,
 *      Session Manager\Environment PROCESSOR_*, HKCC\...\VIDEO, WBEM\CIMOM, Internet Settings\Zones\0..4,
 *      HKCU\Control Panel\Desktop\WindowMetrics).
 */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (NTAPI *pNtOpenKey_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);

#define ST_SUCCESS 0L

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static pNtOpenKey_t pNtOpenKey;
static pNtClose_t pNtClose;

static int query_sz(HKEY k, const WCHAR *name, WCHAR *out, DWORD cap_chars)
{
    DWORD type = 0, cb = cap_chars * sizeof(WCHAR);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    if (r != ERROR_SUCCESS || type != REG_SZ) return 0;
    out[cap_chars - 1] = 0;
    return 1;
}

static int query_dword(HKEY k, const WCHAR *name, DWORD *out)
{
    DWORD type = 0, cb = sizeof(*out);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    return r == ERROR_SUCCESS && type == REG_DWORD && cb == sizeof(*out);
}

static int query_binary(HKEY k, const WCHAR *name, BYTE *out, DWORD *len)
{
    DWORD type = 0;
    LONG r = RegQueryValueExW(k, name, NULL, &type, out, len);
    return r == ERROR_SUCCESS && type == REG_BINARY;
}

static int query_multi_sz(HKEY k, const WCHAR *name, WCHAR *out, DWORD cap_chars)
{
    DWORD type = 0, cb = cap_chars * sizeof(WCHAR);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    return r == ERROR_SUCCESS && type == REG_MULTI_SZ && cb >= 2 * sizeof(WCHAR);
}

static void check_volatile_key(HKEY k)
{
    HKEY sub = NULL;
    LONG r = RegCreateKeyExW(k, L"__w1289_nonvol_probe", 0, NULL, 0 /* non-volatile */, KEY_WRITE, NULL, &sub, NULL);
    CHECK(r == ERROR_CHILD_MUST_BE_VOLATILE);
    if (sub) {
        RegCloseKey(sub);
        RegDeleteKeyW(k, L"__w1289_nonvol_probe");
    }
}

/* 1. Direct Enum open MUST run BEFORE any SetupAPI/CfgMgr32 call in this process */
static void test_pnp_enum_on_demand(void)
{
    HKEY henum = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum", 0, KEY_READ, &henum);
    CHECK(r == ERROR_SUCCESS && henum != NULL);
    if (!henum) return;

    /* Enumerate top-level bus keys */
    DWORD nsub = 0;
    CHECK(RegQueryInfoKeyW(henum, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(nsub >= 5);
    RegCloseKey(henum);

    /* Standard Win11 bus subtrees */
    static const WCHAR *const required_paths[] = {
        L"SYSTEM\\CurrentControlSet\\Enum\\ACPI",
        L"SYSTEM\\CurrentControlSet\\Enum\\PCI",
        L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE\\Volume",
        L"SYSTEM\\CurrentControlSet\\Enum\\SWD\\MMDEVAPI",
        L"SYSTEM\\CurrentControlSet\\Enum\\ROOT\\BASICDISPLAY",
        L"SYSTEM\\CurrentControlSet\\Enum\\ROOT\\VOLMGR",
    };
    for (size_t i = 0; i < sizeof(required_paths) / sizeof(required_paths[0]); i++) {
        HKEY k = NULL;
        CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, required_paths[i], 0, KEY_READ, &k) == ERROR_SUCCESS && k != NULL);
        if (k) {
            DWORD cnt = 0;
            CHECK(RegQueryInfoKeyW(k, NULL, NULL, NULL, &cnt, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && cnt >= 1);
            RegCloseKey(k);
        }
    }

    /* Check PCI first device has valid instance subkey + DeviceDesc + ClassGUID */
    HKEY hpci = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\PCI", 0, KEY_READ, &hpci) == ERROR_SUCCESS) {
        WCHAR devname[256] = { 0 };
        DWORD dlen = 256;
        CHECK(RegEnumKeyExW(hpci, 0, devname, &dlen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        HKEY hdev = NULL;
        if (RegOpenKeyExW(hpci, devname, 0, KEY_READ, &hdev) == ERROR_SUCCESS) {
            WCHAR inst[256] = { 0 };
            DWORD ilen = 256;
            CHECK(RegEnumKeyExW(hdev, 0, inst, &ilen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
            HKEY hinst = NULL;
            if (RegOpenKeyExW(hdev, inst, 0, KEY_READ, &hinst) == ERROR_SUCCESS) {
                WCHAR desc[256] = { 0 }, cguid[64] = { 0 };
                CHECK(query_sz(hinst, L"DeviceDesc", desc, 256) && desc[0] != 0);
                CHECK(query_sz(hinst, L"ClassGUID", cguid, 64) && cguid[0] == L'{');
                HKEY hdp = NULL;
                CHECK(RegOpenKeyExW(hinst, L"Device Parameters", 0, KEY_READ, &hdp) == ERROR_SUCCESS && hdp != NULL);
                if (hdp) RegCloseKey(hdp);
                RegCloseKey(hinst);
            }
            RegCloseKey(hdev);
        }
        RegCloseKey(hpci);
    }

    /* NtOpenKey on \Registry\Machine\System\CurrentControlSet\Enum */
    static const WCHAR nt_enum[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Enum";
    UNICODE_STRING_ us = { (USHORT)(wcslen(nt_enum) * 2), (USHORT)((wcslen(nt_enum) + 1) * 2), (PWSTR)nt_enum };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
    HANDLE nk = NULL;
    CHECK(pNtOpenKey(&nk, KEY_READ, &oa) == ST_SUCCESS && nk != NULL);
    if (nk) pNtClose(nk);
}

static void test_dynamic_fonts(void)
{
    HKEY hf = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0, KEY_READ, &hf) == ERROR_SUCCESS && hf != NULL);
    if (!hf) return;

    DWORD nvals = 0;
    CHECK(RegQueryInfoKeyW(hf, NULL, NULL, NULL, NULL, NULL, NULL, &nvals, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(nvals > 0);

    int tt_found = 0;
    for (DWORD i = 0; i < nvals && i < 64; i++) {
        WCHAR vname[256] = { 0 }, vdata[256] = { 0 };
        DWORD vnc = 256, type = 0, cb = sizeof(vdata);
        if (RegEnumValueW(hf, i, vname, &vnc, NULL, &type, (BYTE *)vdata, &cb) == ERROR_SUCCESS) {
            if (type == REG_SZ && wcsstr(vname, L"(TrueType)") != NULL && vdata[0] != 0) {
                const WCHAR *dot = wcsrchr(vdata, L'.');
                if (dot && (!_wcsicmp(dot, L".ttf") || !_wcsicmp(dot, L".otf") || !_wcsicmp(dot, L".ttc")))
                    tt_found++;
            }
        }
    }
    CHECK(tt_found > 0);
    RegCloseKey(hf);
}

static void test_active_time_bias(void)
{
    HKEY tzk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", 0, KEY_READ, &tzk) == ERROR_SUCCESS && tzk != NULL);
    if (!tzk) return;

    DWORD bias = 0, std_bias = 0, dlt_bias = 0, active_bias = 0;
    CHECK(query_dword(tzk, L"Bias", &bias));
    CHECK(query_dword(tzk, L"StandardBias", &std_bias));
    CHECK(query_dword(tzk, L"DaylightBias", &dlt_bias));
    CHECK(query_dword(tzk, L"ActiveTimeBias", &active_bias));
    RegCloseKey(tzk);

    TIME_ZONE_INFORMATION tzi;
    memset(&tzi, 0, sizeof(tzi));
    DWORD id = GetTimeZoneInformation(&tzi);
    CHECK(id != TIME_ZONE_ID_INVALID);
    LONG expected = (LONG)bias + (id == TIME_ZONE_ID_DAYLIGHT ? (LONG)dlt_bias : (LONG)std_bias);
    CHECK((LONG)active_bias == expected);
}

static void test_hkcu_volatile_env_and_personalize(void)
{
    HKEY ve = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Volatile Environment", 0, KEY_READ | KEY_CREATE_SUB_KEY, &ve) == ERROR_SUCCESS && ve != NULL);
    if (ve) {
        check_volatile_key(ve);
        static const WCHAR *const names[] = {
            L"APPDATA", L"HOMEDRIVE", L"HOMEPATH", L"LOCALAPPDATA",
            L"LOGONSERVER", L"USERDOMAIN", L"USERNAME", L"USERPROFILE", L"SESSIONNAME"
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            WCHAR buf[256] = { 0 };
            CHECK(query_sz(ve, names[i], buf, 256) && buf[0] != 0);
        }
        WCHAR hd[32] = { 0 }, sn[64] = { 0 }, ls[128] = { 0 };
        CHECK(query_sz(ve, L"HOMEDRIVE", hd, 32) && !wcscmp(hd, L"C:"));
        CHECK(query_sz(ve, L"SESSIONNAME", sn, 64) && !wcscmp(sn, L"Console"));
        CHECK(query_sz(ve, L"LOGONSERVER", ls, 128) && ls[0] == L'\\' && ls[1] == L'\\' && ls[2] != 0);
        RegCloseKey(ve);
    }

    HKEY pers = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, KEY_READ, &pers) == ERROR_SUCCESS && pers != NULL);
    if (pers) {
        DWORD v = 99;
        CHECK(query_dword(pers, L"AppsUseLightTheme", &v) && v == 1);
        CHECK(query_dword(pers, L"SystemUsesLightTheme", &v) && v == 1);
        CHECK(query_dword(pers, L"EnableTransparency", &v) && v == 1);
        CHECK(query_dword(pers, L"ColorPrevalence", &v) && v == 0);
        RegCloseKey(pers);
    }
}

static void test_volatile_bcd(void)
{
    HKEY bcd = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"BCD00000000", 0, KEY_READ | KEY_CREATE_SUB_KEY, &bcd) == ERROR_SUCCESS && bcd != NULL);
    if (!bcd) return;
    check_volatile_key(bcd);

    HKEY desc = NULL;
    CHECK(RegOpenKeyExW(bcd, L"Description", 0, KEY_READ, &desc) == ERROR_SUCCESS && desc != NULL);
    if (desc) {
        WCHAR kn[64] = { 0 };
        DWORD sys = 0, tas = 0;
        CHECK(query_sz(desc, L"KeyName", kn, 64) && !wcscmp(kn, L"BCD00000000"));
        CHECK(query_dword(desc, L"System", &sys) && sys == 1);
        CHECK(query_dword(desc, L"TreatAsSystem", &tas) && tas == 1);
        RegCloseKey(desc);
    }

    /* Boot Manager */
    HKEY bm = NULL;
    CHECK(RegOpenKeyExW(bcd, L"Objects\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\\Elements\\12000004", 0, KEY_READ, &bm) == ERROR_SUCCESS && bm != NULL);
    if (bm) {
        WCHAR el[128] = { 0 };
        CHECK(query_sz(bm, L"Element", el, 128) && el[0] != 0);
        RegCloseKey(bm);
    }

    /* Current OS Loader */
    HKEY os = NULL;
    CHECK(RegOpenKeyExW(bcd, L"Objects\\{fa926493-6f1c-4193-a414-58f0b2456d1e}", 0, KEY_READ, &os) == ERROR_SUCCESS && os != NULL);
    if (os) {
        HKEY k = NULL;
        if (RegOpenKeyExW(os, L"Elements\\12000004", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            WCHAR el[128] = { 0 };
            CHECK(query_sz(k, L"Element", el, 128) && !wcscmp(el, L"Windows 11"));
            RegCloseKey(k);
        } else { CHECK(0); }

        static const WCHAR *const bool_els[] = { L"Elements\\26000049", L"Elements\\26000048", L"Elements\\260000a0" };
        for (size_t i = 0; i < sizeof(bool_els) / sizeof(bool_els[0]); i++) {
            HKEY ek = NULL;
            CHECK(RegOpenKeyExW(os, bool_els[i], 0, KEY_READ, &ek) == ERROR_SUCCESS && ek != NULL);
            if (ek) {
                BYTE b[8] = { 0xFF };
                DWORD len = sizeof(b);
                CHECK(query_binary(ek, L"Element", b, &len) && len == 1 && b[0] == 0);
                RegCloseKey(ek);
            }
        }
        HKEY nx = NULL;
        CHECK(RegOpenKeyExW(os, L"Elements\\25000020", 0, KEY_READ, &nx) == ERROR_SUCCESS && nx != NULL);
        if (nx) {
            BYTE b[16] = { 0xFF };
            DWORD len = sizeof(b);
            ULONGLONG v = 99;
            CHECK(query_binary(nx, L"Element", b, &len) && len == 8);
            if (len == 8) { memcpy(&v, b, 8); CHECK(v == 0); }
            RegCloseKey(nx);
        }
        RegCloseKey(os);
    }
    RegCloseKey(bcd);
}

static void test_polish_keys(void)
{
    /* CentralProcessor\0: FeatureSet + Update Revision (8 bytes) */
    HKEY cpu = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &cpu) == ERROR_SUCCESS && cpu != NULL);
    if (cpu) {
        DWORD fset = 0;
        CHECK(query_dword(cpu, L"FeatureSet", &fset) && fset != 0);
        BYTE urev[16] = { 0 };
        DWORD ulen = sizeof(urev);
        CHECK(query_binary(cpu, L"Update Revision", urev, &ulen) && ulen == 8);
        RegCloseKey(cpu);
    }

    /* HARDWARE\DEVICEMAP\{KeyboardClass,PointerClass} */
    HKEY kbd = NULL, ptr = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\KeyboardClass", 0, KEY_READ, &kbd) == ERROR_SUCCESS && kbd != NULL);
    if (kbd) {
        WCHAR v[256] = { 0 };
        CHECK(query_sz(kbd, L"\\Device\\KeyboardClass0", v, 256) && v[0] != 0);
        RegCloseKey(kbd);
    }
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\PointerClass", 0, KEY_READ, &ptr) == ERROR_SUCCESS && ptr != NULL);
    if (ptr) {
        WCHAR v[256] = { 0 };
        CHECK(query_sz(ptr, L"\\Device\\PointerClass0", v, 256) && v[0] != 0);
        RegCloseKey(ptr);
    }

    /* Control\Terminal Server */
    HKEY ts = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 0, KEY_READ, &ts) == ERROR_SUCCESS && ts != NULL);
    if (ts) {
        DWORD deny = 0;
        CHECK(query_dword(ts, L"fDenyTSConnections", &deny) && deny == 1);
        RegCloseKey(ts);
    }

    /* Control\NetworkProvider\Order */
    HKEY np = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order", 0, KEY_READ, &np) == ERROR_SUCCESS && np != NULL);
    if (np) {
        WCHAR ord[256] = { 0 };
        CHECK(query_sz(np, L"ProviderOrder", ord, 256) && !wcscmp(ord, L"RDPNP,LanmanWorkstation,webclient"));
        RegCloseKey(np);
    }

    /* Control\Lsa */
    HKEY lsa = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", 0, KEY_READ, &lsa) == ERROR_SUCCESS && lsa != NULL);
    if (lsa) {
        WCHAR m[256] = { 0 };
        DWORD lm = 0;
        CHECK(query_multi_sz(lsa, L"Authentication Packages", m, 256) && m[0] != 0);
        CHECK(query_multi_sz(lsa, L"Security Packages", m, 256) && m[0] != 0);
        CHECK(query_multi_sz(lsa, L"Notification Packages", m, 256) && m[0] != 0);
        CHECK(query_dword(lsa, L"LmCompatibilityLevel", &lm) && lm == 5);
        RegCloseKey(lsa);
    }

    /* Control\Nls\Sorting\Versions */
    HKEY sort = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\Sorting\\Versions", 0, KEY_READ, &sort) == ERROR_SUCCESS && sort != NULL);
    if (sort) {
        WCHAR ver[64] = { 0 };
        CHECK(query_sz(sort, L"", ver, 64) && !wcscmp(ver, L"00060403"));
        RegCloseKey(sort);
    }

    /* Session Manager\Environment: PROCESSOR_IDENTIFIER, PROCESSOR_LEVEL, PROCESSOR_REVISION */
    HKEY env = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0, KEY_READ, &env) == ERROR_SUCCESS && env != NULL);
    if (env) {
        WCHAR pid[256] = { 0 }, plvl[64] = { 0 }, prev[64] = { 0 };
        CHECK(query_sz(env, L"PROCESSOR_IDENTIFIER", pid, 256) && pid[0] != 0);
        CHECK(query_sz(env, L"PROCESSOR_LEVEL", plvl, 64) && plvl[0] != 0);
        CHECK(query_sz(env, L"PROCESSOR_REVISION", prev, 64) && prev[0] != 0);
        RegCloseKey(env);
    }

    /* HKEY_CURRENT_CONFIG\System\CurrentControlSet\Control\VIDEO */
    HKEY hkcc_vid = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_CONFIG, L"System\\CurrentControlSet\\Control\\VIDEO", 0, KEY_READ, &hkcc_vid) == ERROR_SUCCESS && hkcc_vid != NULL);
    if (hkcc_vid) RegCloseKey(hkcc_vid);

    /* SOFTWARE\Microsoft\WBEM\CIMOM (both native and WOW64 view) */
    HKEY cimom = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WBEM\\CIMOM", 0, KEY_READ, &cimom) == ERROR_SUCCESS && cimom != NULL);
    if (cimom) RegCloseKey(cimom);

    /* SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\0..4 */
    for (int z = 0; z <= 4; z++) {
        WCHAR path[128];
        swprintf(path, 128, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\%d", z);
        HKEY zk = NULL;
        CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &zk) == ERROR_SUCCESS && zk != NULL);
        if (zk) {
            WCHAR dn[128] = { 0 };
            DWORD flags = 0;
            CHECK(query_sz(zk, L"DisplayName", dn, 128) && dn[0] != 0);
            CHECK(query_dword(zk, L"Flags", &flags) && flags != 0);
            RegCloseKey(zk);
        }
    }

    /* HKCU\Control Panel\Desktop\WindowMetrics */
    HKEY wm = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\WindowMetrics", 0, KEY_READ, &wm) == ERROR_SUCCESS && wm != NULL);
    if (wm) {
        DWORD dpi = 0;
        WCHAR buf[64] = { 0 };
        CHECK(query_dword(wm, L"AppliedDPI", &dpi) && dpi == 96);
        CHECK(query_sz(wm, L"CaptionHeight", buf, 64) && buf[0] == L'-');
        CHECK(query_sz(wm, L"ScrollWidth", buf, 64) && buf[0] == L'-');
        CHECK(query_sz(wm, L"IconSpacing", buf, 64) && buf[0] == L'-');
        RegCloseKey(wm);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtOpenKey = (pNtOpenKey_t)GetProcAddress(ntdll, "NtOpenKey");
    pNtClose = (pNtClose_t)GetProcAddress(ntdll, "NtClose");
    CHECK(pNtOpenKey && pNtClose);

    test_pnp_enum_on_demand();
    test_dynamic_fonts();
    test_active_time_bias();
    test_hkcu_volatile_env_and_personalize();
    test_volatile_bcd();
    test_polish_keys();

    if (g_fail) {
        printf("WAVE_1289_REG_WIN11_TREES FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1289_REG_WIN11_TREES OK\n");
    return 0;
}
