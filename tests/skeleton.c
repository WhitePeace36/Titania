/* The Windows skeleton (gen/skeleton.txt, src/skeleton.cpp) as a program sees it, run by tests/skeleton.sh:
 *   skeleton.exe            folders, drivers\etc files and registry entries of a fresh Windows 10, in both registry views
 *   skeleton.exe userdata   writes user data the next start must keep (a changed hosts file, a changed value, a file)
 *   skeleton.exe kept       the user data is unchanged
 *   skeleton.exe remove     removes skeleton keys/values (an older prefix lacks them)
 *   skeleton.exe restored   they are back (a removed value restored, the user's values untouched)
 *   skeleton.exe locale NAME ACP OEMCP MACCP ZONE   Nls, International and the zone follow the host's locale and zone
 *                           (run with TITANIA_LOCALE and TZ set), and agree with the locale and zone functions */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <sddl.h>
#include <winsvc.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static const char *const UNINSTALL = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
static const char *const ENVKEY = "System\\CurrentControlSet\\Control\\Session Manager\\Environment";
static const char *const KERNELKEY = "System\\CurrentControlSet\\Control\\Session Manager\\kernel";

static BOOL is_dir(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
static BOOL is_file(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }
static LONG get_sz(HKEY root, const char *key, const char *name, DWORD flags, char *out, DWORD n)
{
    out[0] = 0;
    return RegGetValueA(root, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | flags, NULL, out, &n);
}
static LONG get_dword(HKEY root, const char *key, const char *name, DWORD *out)
{
    DWORD n = sizeof *out;
    return RegGetValueA(root, key, name, RRF_RT_REG_DWORD, NULL, out, &n);
}
static BOOL key_exists(HKEY root, const char *key, REGSAM view)
{
    HKEY h;
    if (RegOpenKeyExA(root, key, 0, KEY_READ | view, &h)) return FALSE;
    RegCloseKey(h);
    return TRUE;
}
static void user_sid(char *out, size_t n)
{
    HANDLE tok; BYTE buf[256]; DWORD len; char *s = NULL;
    out[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len) && ConvertSidToStringSidA(((TOKEN_USER *)buf)->User.Sid, &s)) {
        snprintf(out, n, "%s", s);
        LocalFree(s);
    }
    CloseHandle(tok);
}

static LONG get_w(HKEY root, const WCHAR *key, const WCHAR *name, WCHAR *out, DWORD n)
{
    out[0] = 0; n *= sizeof(WCHAR);
    return RegGetValueW(root, key, name, RRF_RT_REG_SZ | RRF_NOEXPAND, NULL, out, &n);
}
/* a registry value equals a GetLocaleInfoEx string of the user locale */
static void same_info(const WCHAR *key, const WCHAR *name, LCTYPE type)
{
    WCHAR r[128], l[128] = L"?";
    CHECK(GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, type, l, 128) > 0);
    LONG e = get_w(HKEY_CURRENT_USER, key, name, r, 128);
    if (e || wcscmp(r, l)) { printf("FAIL: International %ls = \"%ls\" (error %ld), GetLocaleInfoEx \"%ls\"\n", name, r, e, l); fails++; }
}
/* Nls, Control Panel\International, TimeZoneInformation and the zone's Time Zones key agree with what the locale and
 * zone functions report; the floating-point units match the processors */
static void consistent(void)
{
    char v[256], x[64];
    WCHAR w[256], w2[256];
    DWORD d = 99, n, type;
    static const char *const NLS = "System\\CurrentControlSet\\Control\\Nls\\";
    snprintf(x, sizeof x, "%u", GetACP());
    snprintf(v, sizeof v, "%sCodePage", NLS);
    char cp[32];
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "ACP", 0, cp, sizeof cp) == ERROR_SUCCESS && !strcmp(cp, x));
    snprintf(x, sizeof x, "%u", GetOEMCP());
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "OEMCP", 0, cp, sizeof cp) == ERROR_SUCCESS && !strcmp(cp, x));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "MACCP", 0, cp, sizeof cp) == ERROR_SUCCESS && atoi(cp) >= 10000);
    snprintf(v, sizeof v, "%sLocale", NLS);
    snprintf(x, sizeof x, "%08X", (unsigned)GetSystemDefaultLCID());
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "", 0, cp, sizeof cp) == ERROR_SUCCESS && !strcmp(cp, x));
    snprintf(v, sizeof v, "%sLanguage", NLS);
    snprintf(x, sizeof x, "%04X", (unsigned)GetSystemDefaultLangID());
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "Default", 0, cp, sizeof cp) == ERROR_SUCCESS && !strcmp(cp, x));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, v, "InstallLanguage", 0, cp, sizeof cp) == ERROR_SUCCESS && strlen(cp) == 4);

    static const WCHAR INTL[] = L"Control Panel\\International";
    CHECK(GetUserDefaultLocaleName(w2, 256) > 0);
    CHECK(get_w(HKEY_CURRENT_USER, INTL, L"LocaleName", w, 256) == ERROR_SUCCESS && !wcscmp(w, w2));
    snprintf(x, sizeof x, "%08X", (unsigned)GetUserDefaultLCID());
    CHECK(get_sz(HKEY_CURRENT_USER, "Control Panel\\International", "Locale", 0, cp, sizeof cp) == ERROR_SUCCESS && !strcmp(cp, x));
    same_info(INTL, L"sShortDate", LOCALE_SSHORTDATE); same_info(INTL, L"sLongDate", LOCALE_SLONGDATE);
    same_info(INTL, L"sDecimal", LOCALE_SDECIMAL); same_info(INTL, L"sThousand", LOCALE_STHOUSAND);
    same_info(INTL, L"sList", LOCALE_SLIST); same_info(INTL, L"sTimeFormat", LOCALE_STIMEFORMAT);
    same_info(INTL, L"sShortTime", LOCALE_SSHORTTIME); same_info(INTL, L"sCurrency", LOCALE_SCURRENCY);
    same_info(INTL, L"sCountry", LOCALE_SCOUNTRY); same_info(INTL, L"sLanguage", LOCALE_SABBREVLANGNAME);
    same_info(INTL, L"iCountry", LOCALE_ICOUNTRY); same_info(INTL, L"iFirstDayOfWeek", LOCALE_IFIRSTDAYOFWEEK);
    same_info(INTL, L"iMeasure", LOCALE_IMEASURE); same_info(INTL, L"iPaperSize", LOCALE_IPAPERSIZE);
    same_info(INTL, L"s1159", LOCALE_S1159); same_info(INTL, L"NumShape", LOCALE_IDIGITSUBSTITUTION);
    same_info(L"Control Panel\\International\\Geo", L"Nation", LOCALE_IGEOID);
    same_info(L"Control Panel\\International\\Geo", L"Name", LOCALE_SISO3166CTRYNAME);
    /* every value a REG_SZ, as on Windows (iCountry is "1", not a REG_DWORD) */
    n = sizeof d;
    CHECK(RegGetValueA(HKEY_CURRENT_USER, "Control Panel\\International", "iCountry", RRF_RT_REG_DWORD, NULL, &d, &n) == ERROR_UNSUPPORTED_TYPE);

    /* the zone */
    DYNAMIC_TIME_ZONE_INFORMATION dtz;
    CHECK(GetDynamicTimeZoneInformation(&dtz) != TIME_ZONE_ID_INVALID);
    static const WCHAR TZK[] = L"System\\CurrentControlSet\\Control\\TimeZoneInformation";
    CHECK(get_w(HKEY_LOCAL_MACHINE, TZK, L"TimeZoneKeyName", w, 256) == ERROR_SUCCESS && !wcscmp(w, dtz.TimeZoneKeyName));
    CHECK(get_w(HKEY_LOCAL_MACHINE, TZK, L"StandardName", w, 256) == ERROR_SUCCESS && !wcscmp(w, dtz.StandardName));
    CHECK(get_w(HKEY_LOCAL_MACHINE, TZK, L"DaylightName", w, 256) == ERROR_SUCCESS && !wcscmp(w, dtz.DaylightName));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\TimeZoneInformation", "Bias", &d) == ERROR_SUCCESS && (LONG)d == dtz.Bias);
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\TimeZoneInformation", "DaylightBias", &d) == ERROR_SUCCESS && (LONG)d == dtz.DaylightBias);
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\TimeZoneInformation", "DynamicDaylightTimeDisabled", &d) == ERROR_SUCCESS && d == 0);
    SYSTEMTIME st; n = sizeof st;
    CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, TZK, L"StandardStart", RRF_RT_REG_BINARY, NULL, &st, &n) == ERROR_SUCCESS && n == 16 && !memcmp(&st, &dtz.StandardDate, 16));
    n = sizeof st;
    CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, TZK, L"DaylightStart", RRF_RT_REG_BINARY, NULL, &st, &n) == ERROR_SUCCESS && n == 16 && !memcmp(&st, &dtz.DaylightDate, 16));
    /* the zone's Time Zones key, in both views (shared): TZI is REG_TZI_FORMAT, 44 bytes; a short buffer gets ERROR_MORE_DATA */
    WCHAR zk[300];
    swprintf(zk, 300, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\%ls", dtz.TimeZoneKeyName);
    struct { LONG bias, sbias, dbias; SYSTEMTIME s, dl; } tzi;
    BYTE small[8];
    for (int view = 0; view < 2; view++) {
        DWORD fl = RRF_RT_REG_BINARY | (view ? RRF_SUBKEY_WOW6432KEY : RRF_SUBKEY_WOW6464KEY);
        n = sizeof tzi;
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, zk, L"TZI", fl, &type, &tzi, &n) == ERROR_SUCCESS && type == REG_BINARY && n == 44);
        n = sizeof small;
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, zk, L"TZI", fl, NULL, small, &n) == ERROR_MORE_DATA && n == 44);
    }
    CHECK(get_w(HKEY_LOCAL_MACHINE, zk, L"Display", w, 256) == ERROR_SUCCESS && !wcsncmp(w, L"(UTC", 4));
    if (wcscmp(dtz.TimeZoneKeyName, L"UTC")) {   /* the host's zone: its rules (UTC: the list's entry, kept) */
        CHECK(tzi.bias == dtz.Bias && tzi.dbias == dtz.DaylightBias && !memcmp(&tzi.s, &dtz.StandardDate, 16) && !memcmp(&tzi.dl, &dtz.DaylightDate, 16));
        CHECK(get_w(HKEY_LOCAL_MACHINE, zk, L"Std", w, 256) == ERROR_SUCCESS && !wcscmp(w, dtz.StandardName));
    }
    /* UTC: always there, no bias, no daylight time */
    static const char UTC[] = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\UTC";
    n = sizeof tzi; memset(&tzi, 0x55, sizeof tzi);
    CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, UTC, "TZI", RRF_RT_REG_BINARY, NULL, &tzi, &n) == ERROR_SUCCESS && n == 44 && !tzi.bias && !tzi.dbias && !tzi.s.wMonth && !tzi.dl.wMonth);
    CHECK(get_sz(HKEY_LOCAL_MACHINE, UTC, "Display", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "(UTC) Coordinated Universal Time"));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, UTC, "Std", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "Coordinated Universal Time"));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, UTC, "Dlt", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "Coordinated Universal Time"));
    CHECK(!key_exists(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\No Such Standard Time", 0));
    /* the names in the user's language: strings of tzres.dll */
    {
        static const char *const names[] = { "MUI_Std", "MUI_Dlt", "MUI_Display" };
        HKEY z;
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, UTC, 0, KEY_READ, &z) == 0);
        for (int i = 0; i < 3; i++) {
            char raw[64] = ""; WCHAR wa[128] = L"", wb[128] = L"", wn[32], wsys[MAX_PATH]; DWORD n = sizeof raw, m = sizeof wb;
            GetSystemDirectoryW(wsys, MAX_PATH); swprintf(wn, 32, L"%hs", names[i]);
            CHECK(!RegQueryValueExA(z, names[i], NULL, NULL, (BYTE *)raw, &n) && !strncmp(raw, "@tzres.dll,-", 12));
            CHECK(!RegLoadMUIStringW(z, wn, wa, sizeof wa, NULL, 0, wsys) && !RegQueryValueExW(z, wn + 4, NULL, NULL, (BYTE *)wb, &m) && wa[0] && !wcscmp(wa, wb));
        }
        RegCloseKey(z);
        HMODULE m = LoadLibraryExA("tzres.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE); CHECK(m != NULL); FreeLibrary(m);
        m = LoadLibraryA("tzres.dll"); WCHAR s[8]; CHECK(m && LoadStringW(m, 9, s, 8) == 0 && LoadStringW(m, 10, s, 8) == 7); FreeLibrary(m);
    }

    /* HARDWARE: a floating-point unit per processor, with the processor's identifier */
    HKEY cpu, fpu;
    DWORD ncpu = 0, nfpu = 0;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor", 0, KEY_READ, &cpu) == ERROR_SUCCESS);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\FloatingPointProcessor", 0, KEY_READ, &fpu) == ERROR_SUCCESS);
    CHECK(RegQueryInfoKeyA(cpu, NULL, NULL, NULL, &ncpu, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && ncpu >= 1);
    CHECK(RegQueryInfoKeyA(fpu, NULL, NULL, NULL, &nfpu, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && nfpu == ncpu);
    CHECK(get_sz(cpu, "0", "Identifier", 0, v, sizeof v) == ERROR_SUCCESS && v[0]);
    CHECK(get_sz(fpu, "0", "Identifier", 0, x, sizeof x) == ERROR_SUCCESS && !strcmp(v, x));
    snprintf(x, sizeof x, "%lu", ncpu);
    CHECK(!key_exists(fpu, x, 0));   /* none past the last processor */
    RegCloseKey(cpu); RegCloseKey(fpu);
    CHECK(key_exists(HKEY_LOCAL_MACHINE, "HARDWARE\\DEVICEMAP", 0) && key_exists(HKEY_LOCAL_MACHINE, "HARDWARE\\RESOURCEMAP", 0));
}

/* the standard services' keys agree with what the service control manager reports */
static void services(void)
{
    static const char *const names[] = { "Audiosrv", "BITS", "CryptSvc", "Dhcp", "Dnscache", "EventLog", "LanmanWorkstation", "nsi", "PlugPlay",
                                         "Power", "ProfSvc", "RpcSs", "Schedule", "seclogon", "Themes", "W32Time", "Winmgmt", "wuauserv" };
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    for (size_t i = 0; scm && i < sizeof names / sizeof *names; i++) {
        char key[160], v[512], ex[512];
        union { QUERY_SERVICE_CONFIGA c; BYTE b[8192]; } q;
        DWORD need = 0, d = 99, type = 0, n = sizeof v;
        snprintf(key, sizeof key, "System\\CurrentControlSet\\Services\\%s", names[i]);
        SC_HANDLE s = OpenServiceA(scm, names[i], SERVICE_QUERY_CONFIG);
        if (!s || !QueryServiceConfigA(s, &q.c, sizeof q, &need)) { printf("FAIL: service %s (error %lu)\n", names[i], GetLastError()); fails++; if (s) CloseServiceHandle(s); continue; }
        CloseServiceHandle(s);
        if (get_dword(HKEY_LOCAL_MACHINE, key, "Start", &d) || d != q.c.dwStartType) { printf("FAIL: %s Start %lu, SCM %lu\n", names[i], d, q.c.dwStartType); fails++; }
        if (get_dword(HKEY_LOCAL_MACHINE, key, "Type", &d) || d != q.c.dwServiceType) { printf("FAIL: %s Type %lu, SCM %lu\n", names[i], d, q.c.dwServiceType); fails++; }
        CHECK(get_dword(HKEY_LOCAL_MACHINE, key, "ErrorControl", &d) == ERROR_SUCCESS && d == q.c.dwErrorControl);
        if (get_sz(HKEY_LOCAL_MACHINE, key, "ObjectName", 0, v, sizeof v) || _stricmp(v, q.c.lpServiceStartName)) {
            printf("FAIL: %s ObjectName \"%s\", SCM \"%s\"\n", names[i], v, q.c.lpServiceStartName); fails++;
        }
        CHECK(get_sz(HKEY_LOCAL_MACHINE, key, "DisplayName", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, q.c.lpDisplayName));
        /* ImagePath: REG_EXPAND_SZ with %SystemRoot%, the SCM's path once expanded */
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, key, "ImagePath", RRF_RT_ANY | RRF_NOEXPAND, &type, v, &n) == ERROR_SUCCESS && type == REG_EXPAND_SZ &&
              !strncmp(v, "%SystemRoot%\\", 13));
        if (!ExpandEnvironmentStringsA(v, ex, sizeof ex) || _stricmp(ex, q.c.lpBinaryPathName)) { printf("FAIL: %s ImagePath \"%s\", SCM \"%s\"\n", names[i], ex, q.c.lpBinaryPathName); fails++; }
    }
    /* a service Windows does not have: no key, and the SCM does not know it */
    CHECK(!key_exists(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\TitaniaNoSuchService", 0));
    SetLastError(0);
    CHECK(scm && !OpenServiceA(scm, "TitaniaNoSuchService", SERVICE_QUERY_CONFIG) && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    if (scm) CloseServiceHandle(scm);
}

/* skeleton.exe locale NAME ACP OEMCP MACCP ZONE: the values of the host locale and zone the test set */
static void locale(char **a)
{
    char v[128];
    WCHAR w[128], want[128];
    consistent();
    MultiByteToWideChar(CP_UTF8, 0, a[0], -1, want, 128);
    CHECK(get_w(HKEY_CURRENT_USER, L"Control Panel\\International", L"LocaleName", w, 128) == ERROR_SUCCESS && !wcscmp(w, want));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\Nls\\CodePage", "ACP", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, a[1]));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\Nls\\CodePage", "OEMCP", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, a[2]));
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\Nls\\CodePage", "MACCP", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, a[3]));
    MultiByteToWideChar(CP_UTF8, 0, a[4], -1, want, 128);
    CHECK(get_w(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\TimeZoneInformation", L"TimeZoneKeyName", w, 128) == ERROR_SUCCESS && !wcscmp(w, want));
}

/* Control Panel\International keeps a program's value until the format locale changes (review 260 M2):
 * "set" writes sShortDate, "kept" finds it, "reset" finds the locale's again; zone: the TimeZoneKeyName expected */
static const char MY_DATE[] = "yy/MM/dd!";
static void fmt(const char *step, const char *zone)
{
    char v[128];
    WCHAR w[128], l[128] = L"?";
    if (!strcmp(step, "set")) {
        CHECK(RegSetKeyValueA(HKEY_CURRENT_USER, "Control Panel\\International", "sShortDate", REG_SZ, MY_DATE, sizeof MY_DATE) == ERROR_SUCCESS);
    } else if (!strcmp(step, "kept")) {
        CHECK(get_sz(HKEY_CURRENT_USER, "Control Panel\\International", "sShortDate", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, MY_DATE));
    } else {
        CHECK(GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_SSHORTDATE, l, 128) > 0);
        CHECK(get_w(HKEY_CURRENT_USER, L"Control Panel\\International", L"sShortDate", w, 128) == ERROR_SUCCESS && !wcscmp(w, l));
    }
    /* the zone follows its own sources in every step */
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\TimeZoneInformation", "TimeZoneKeyName", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, zone));
}

static void fresh(void)
{
    char p[MAX_PATH], v[512], w[512], sid[128];
    /* folders programs probe */
    static const char *const dirs[] = {
        "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs", "C:\\Program Files\\Common Files", "C:\\Program Files (x86)\\Common Files",
        "C:\\users\\Public\\Documents", "C:\\users\\Public\\Desktop", "C:\\users\\Default\\AppData\\Local",
        "C:\\Windows\\Fonts", "C:\\Windows\\INF", "C:\\Windows\\Installer", "C:\\Windows\\Microsoft.NET", "C:\\Windows\\servicing",
        "C:\\Windows\\System32\\drivers\\etc", "C:\\Windows\\System32\\config\\systemprofile", "C:\\Windows\\System32\\spool\\drivers",
        "C:\\Windows\\System32\\wbem", "C:\\Windows\\System32\\catroot2", "C:\\Windows\\SysWOW64\\wbem",
        "C:\\Program Files\\Internet Explorer", "C:\\Program Files (x86)\\Windows NT\\Accessories", "C:\\Program Files\\WindowsPowerShell\\Modules",
        "C:\\users\\Default\\AppData\\LocalLow", "C:\\Windows\\Microsoft.NET\\Framework64", "C:\\Windows\\Logs\\CBS", "C:\\Windows\\assembly",
        /* System32 folders the file system redirector does not exempt: a 32-bit program sees them through Sysnative */
#ifdef _WIN64
        "C:\\Windows\\System32\\config\\RegBack", "C:\\Windows\\System32\\drivers\\UMDF",
#else
        "C:\\Windows\\Sysnative\\config\\RegBack", "C:\\Windows\\Sysnative\\drivers\\UMDF",
#endif
    };
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) if (!is_dir(dirs[i])) { printf("FAIL: no folder %s\n", dirs[i]); fails++; }
    /* the user's known folders, through the profile path */
    static const char *const user[] = { "3D Objects", "Contacts", "Desktop", "Downloads", "Favorites", "Links", "Music", "Pictures",
                                        "Saved Games", "Searches", "Videos", "AppData\\LocalLow", "AppData\\Local\\Temp" };
    CHECK(GetEnvironmentVariableA("USERPROFILE", w, sizeof w) > 0);
    for (size_t i = 0; i < sizeof user / sizeof *user; i++) {
        snprintf(p, sizeof p, "%s\\%s", w, user[i]);
        if (!is_dir(p)) { printf("FAIL: no folder %s\n", p); fails++; }
    }
    /* drivers\etc: Windows' files and format (CRLF; the services file names the usual ports) */
    static const char *const etc[] = { "hosts", "lmhosts.sam", "networks", "protocol", "services" };
    for (size_t i = 0; i < sizeof etc / sizeof *etc; i++) {
        snprintf(p, sizeof p, "C:\\Windows\\System32\\drivers\\etc\\%s", etc[i]);
        if (!is_file(p)) { printf("FAIL: no file %s\n", p); fails++; }
    }
    FILE *f = fopen("C:\\Windows\\System32\\drivers\\etc\\services", "rb");
    CHECK(f != NULL);
    if (f) {
        char b[16384]; size_t r = fread(b, 1, sizeof b - 1, f); b[r] = 0; fclose(f);
        CHECK(strstr(b, "\r\nhttp            80/tcp\r\n") != NULL);
        CHECK(strstr(b, "\r\nhttps           443/tcp\r\n") != NULL);
        CHECK(strstr(b, "MCom") == NULL);   /* port numbers only, no text of Windows' file */
    }
    /* 32-bit view of the file system: drivers\etc is not redirected, SysWOW64 has its own folders */
    CHECK(is_file("C:\\Windows\\System32\\drivers\\etc\\hosts"));
    /* not there: a name no skeleton entry has (the failure case of the probe) */
    CHECK(!is_dir("C:\\Windows\\System32\\no-such-folder") && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* registry: Uninstall in both views, the 32-bit one its own key (Wow6432Node) */
    CHECK(key_exists(HKEY_LOCAL_MACHINE, UNINSTALL, KEY_WOW64_64KEY));
    CHECK(key_exists(HKEY_LOCAL_MACHINE, UNINSTALL, KEY_WOW64_32KEY));
    CHECK(key_exists(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths", 0));
    CHECK(key_exists(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\NET Framework Setup\\NDP", 0));
    CHECK(key_exists(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0));
    /* standard Wine keys intentionally present for the Linux/Proton anti-cheat allow-path */
    HKEY h = NULL;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS);
    if (h) { RegCloseKey(h); h = NULL; }
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_32KEY, &h) == ERROR_SUCCESS);
    if (h) { RegCloseKey(h); h = NULL; }
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wine", 0, KEY_READ, &h) == ERROR_SUCCESS);
    if (h) { RegCloseKey(h); h = NULL; }
    /* Windows NT\CurrentVersion: the seeded build and the skeleton's values, in both views */
    for (int view = 0; view < 2; view++) {
        DWORD fl = view ? RRF_SUBKEY_WOW6432KEY : RRF_SUBKEY_WOW6464KEY;
        CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", fl, v, sizeof v) == ERROR_SUCCESS && strlen(v) == 5);
        CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "BuildBranch", fl, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "ge_release"));
        CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "CurrentType", fl, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "Multiprocessor Free"));
        CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", "DevicePath", fl, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "%SystemRoot%\\inf"));
    }
    /* Session Manager\kernel: on every Windows (anti-cheats open it), also under ControlSet001 */
    DWORD k = 0;
    CHECK(key_exists(HKEY_LOCAL_MACHINE, KERNELKEY, 0) && key_exists(HKEY_LOCAL_MACHINE, "System\\ControlSet001\\Control\\Session Manager\\kernel", 0));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, KERNELKEY, "ObCaseInsensitive", &k) == ERROR_SUCCESS && k == 1);
    /* REG_EXPAND_SZ where Windows has it */
    DWORD type = 0, n = sizeof v;
    CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, ENVKEY, "ComSpec", RRF_RT_ANY | RRF_NOEXPAND, &type, v, &n) == ERROR_SUCCESS && type == REG_EXPAND_SZ &&
          !strcmp(v, "%SystemRoot%\\system32\\cmd.exe"));
    /* the profile of the process's user, as the token names it */
    user_sid(sid, sizeof sid);
    CHECK(!strncmp(sid, "S-1-5-21-", 9));
    snprintf(p, sizeof p, "Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", sid);
    DWORD d = 99;
    CHECK(get_sz(HKEY_LOCAL_MACHINE, p, "ProfileImagePath", 0, v, sizeof v) == ERROR_SUCCESS && !_stricmp(v, w));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, p, "State", &d) == ERROR_SUCCESS && d == 0);
    CHECK(get_dword(HKEY_LOCAL_MACHINE, p, "FullProfile", &d) == ERROR_SUCCESS && d == 1);
    /* "Sid": the binary form of the token's SID (programs find a profile by it); ProfileList is shared, so the
     * 32-bit view has it too */
    {
        HANDLE tok; BYTE tu[256], sb[128]; DWORD len = 0, sn = sizeof sb, st = 0;
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, p, "Sid", RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6432KEY, &st, sb, &sn) == ERROR_SUCCESS && st == REG_BINARY);
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            CHECK(GetTokenInformation(tok, TokenUser, tu, sizeof tu, &len));
            PSID us = ((TOKEN_USER *)tu)->User.Sid;
            CHECK(sn == GetLengthSid(us) && IsValidSid((PSID)sb) && EqualSid((PSID)sb, us));
            CloseHandle(tok);
        }
        /* too small a buffer: ERROR_MORE_DATA and the size needed */
        DWORD small = 4;
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, p, "Sid", RRF_RT_REG_BINARY, NULL, sb, &small) == ERROR_MORE_DATA && small == sn);
    }
    /* the system profiles of a fresh Windows: LocalSystem (Flags 12, its binary SID), LocalService, NetworkService */
    static const char *const LIST = "Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\";
    snprintf(p, sizeof p, "%sS-1-5-18", LIST);
    CHECK(get_sz(HKEY_LOCAL_MACHINE, p, "ProfileImagePath", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "%systemroot%\\system32\\config\\systemprofile"));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, p, "Flags", &d) == ERROR_SUCCESS && d == 12);
    {
        BYTE sb[64]; DWORD sn = sizeof sb; PSID sys = NULL;
        CHECK(ConvertStringSidToSidA("S-1-5-18", &sys));
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, p, "Sid", RRF_RT_REG_BINARY, NULL, sb, &sn) == ERROR_SUCCESS && sys && sn == GetLengthSid(sys) && EqualSid((PSID)sb, sys));
        LocalFree(sys);
    }
    snprintf(p, sizeof p, "%sS-1-5-19", LIST);
    CHECK(get_sz(HKEY_LOCAL_MACHINE, p, "ProfileImagePath", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "%systemroot%\\ServiceProfiles\\LocalService"));
    snprintf(p, sizeof p, "%sS-1-5-20", LIST);
    CHECK(get_sz(HKEY_LOCAL_MACHINE, p, "ProfileImagePath", RRF_SUBKEY_WOW6432KEY, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "%systemroot%\\ServiceProfiles\\NetworkService"));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, p, "State", &d) == ERROR_SUCCESS && d == 0);
    /* cmd, reg, regedit: the builtins' stub files where Windows has the programs */
    static const char *const progs[] = { "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\reg.exe", "C:\\Windows\\regedit.exe",
                                         "C:\\Windows\\SysWOW64\\cmd.exe", "C:\\Windows\\SysWOW64\\regedit.exe" };
    for (size_t i = 0; i < sizeof progs / sizeof *progs; i++) if (!is_file(progs[i])) { printf("FAIL: no file %s\n", progs[i]); fails++; }
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", "ProfilesDirectory", 0, v, sizeof v) == ERROR_SUCCESS &&
          !strcmp(v, "%SystemDrive%\\users"));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\Setup", "SystemSetupInProgress", &d) == ERROR_SUCCESS && d == 0);
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", &d) == ERROR_SUCCESS && d == 1);
    CHECK(get_dword(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "HideFileExt", &d) == ERROR_SUCCESS && d == 1);
    /* a value no skeleton entry has: missing, with the error Windows gives */
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\Setup", "NoSuchSkeletonValue", &d) == ERROR_FILE_NOT_FOUND);
    /* the system environment's TEMP does not override the user's (the environment wins over the registry) */
    CHECK(GetEnvironmentVariableA("TEMP", v, sizeof v) > 0 && _strnicmp(v, w, strlen(w)) == 0);
    /* every folder Shell Folders names exists (the shell's cache of SHGetKnownFolderPath's answers) */
    static const char *const SF[] = { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders" };
    for (int root = 0; root < 2; root++) {
        HKEY k;
        CHECK(RegOpenKeyExA(root ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER, SF[0], 0, KEY_READ, &k) == ERROR_SUCCESS);
        char name[128]; BYTE data[MAX_PATH]; DWORD nl, dl, t;
        for (DWORD i = 0; nl = sizeof name, dl = sizeof data, !RegEnumValueA(k, i, name, &nl, NULL, &t, data, &dl); i++) {
            if (t != REG_SZ || name[0] == '!' || !strcmp(name, "OEM Links")) continue;   /* OEM Links: not on a fresh Windows either */
            if (!is_dir((char *)data)) { printf("FAIL: %s Shell Folders \"%s\": no folder %s\n", root ? "HKLM" : "HKCU", name, (char *)data); fails++; }
        }
        RegCloseKey(k);
    }
    consistent();
    services();
}

static const char HOSTS[] = "127.0.0.1 my.host\r\n";

static void userdata(void)
{
    FILE *f = fopen("C:\\Windows\\System32\\drivers\\etc\\hosts", "wb");
    CHECK(f != NULL);
    if (f) { fputs(HOSTS, f); fclose(f); }
    f = fopen("C:\\users\\Public\\Documents\\mine.txt", "wb");
    CHECK(f != NULL);
    if (f) { fputs("mine", f); fclose(f); }
    DWORD d = 0;
    CHECK(RegSetKeyValueA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "HideFileExt", REG_DWORD, &d, 4) == ERROR_SUCCESS);
    CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "BuildBranch", REG_SZ, "mine", 5) == ERROR_SUCCESS);
}

static void kept(void)
{
    char b[256] = "", v[64];
    FILE *f = fopen("C:\\Windows\\System32\\drivers\\etc\\hosts", "rb");
    CHECK(f != NULL);
    if (f) { size_t r = fread(b, 1, sizeof b - 1, f); b[r] = 0; fclose(f); }
    CHECK(!strcmp(b, HOSTS));
    CHECK(is_file("C:\\users\\Public\\Documents\\mine.txt"));
    DWORD d = 7;
    CHECK(get_dword(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "HideFileExt", &d) == ERROR_SUCCESS && d == 0);
    CHECK(get_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "BuildBranch", 0, v, sizeof v) == ERROR_SUCCESS && !strcmp(v, "mine"));
}

static void remove_entries(void)
{
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, UNINSTALL, KEY_WOW64_64KEY, 0) == ERROR_SUCCESS);
    CHECK(!key_exists(HKEY_LOCAL_MACHINE, UNINSTALL, KEY_WOW64_64KEY));
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, KERNELKEY, KEY_WOW64_64KEY, 0) == ERROR_SUCCESS);   /* (a prefix from before it was seeded) */
    CHECK(!key_exists(HKEY_LOCAL_MACHINE, KERNELKEY, 0));
    HKEY h;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\Setup", 0, KEY_SET_VALUE, &h) == ERROR_SUCCESS);
    CHECK(RegDeleteValueA(h, "SystemSetupInProgress") == ERROR_SUCCESS);
    RegCloseKey(h);
}

static void restored(void)
{
    DWORD d = 7;
    CHECK(key_exists(HKEY_LOCAL_MACHINE, UNINSTALL, KEY_WOW64_64KEY));
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "System\\Setup", "SystemSetupInProgress", &d) == ERROR_SUCCESS && d == 0);
    CHECK(get_dword(HKEY_LOCAL_MACHINE, KERNELKEY, "obcaseinsensitive", &d) == ERROR_SUCCESS && d == 1);
    kept();
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!*mode) fresh();
    else if (!strcmp(mode, "userdata")) userdata();
    else if (!strcmp(mode, "kept")) kept();
    else if (!strcmp(mode, "remove")) remove_entries();
    else if (!strcmp(mode, "restored")) restored();
    else if (!strcmp(mode, "locale") && argc == 7) locale(argv + 2);
    else if (!strcmp(mode, "fmt") && argc == 4) fmt(argv[2], argv[3]);
    else { printf("unknown mode %s\n", mode); return 2; }
    if (fails) { printf("%d failure(s)\n", fails); return 1; }
    printf("SKELETON %s OK\n", *mode ? mode : "FRESH");
    return 0;
}
