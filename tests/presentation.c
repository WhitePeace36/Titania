/* What an ordinary program sees of the system: Windows, never Wine or Linux (DECISIONS 46), and the same values through
 * every API that reports them (missing p1-8 "Seen failing in real games").
 *   presentation.exe leak      no Wine/Linux export names, registry keys, environment variables or Unix module paths;
 *                              Windows-like version resources on the builtins
 *   presentation.exe version   GetVersionEx/RtlGetVersion/KUSER_SHARED_DATA/PEB/registry/WMI: one Windows version
 *   presentation.exe memory    GlobalMemoryStatusEx/GetPerformanceInfo/NtQuerySystemInformation/KUSER/WMI agree
 *   presentation.exe memfake   the same on a fake /proc/meminfo (exact values)
 *   presentation.exe memover   a fake meminfo of a swapless, overcommitted machine (the charge clamped)
 *   presentation.exe cpu       CPUID/registry/GetSystemInfo/GetLogicalProcessorInformation(Ex)/KUSER/environment/WMI agree
 * tests/run_tests.sh runs "leak" with host variables a Linux session has (HOME, XDG_*, WINEPREFIX, ...) and without
 * TITANIA_TEST_ENV, so the block is the one a program started from Linux gets. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <wchar.h>
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <wbemcli.h>
#include <cpuid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef NTSTATUS (WINAPI *qsi_t)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *rgv_t)(RTL_OSVERSIONINFOEXW *);
static qsi_t qsi;

/* ---------------------------------------------------------------- WMI */
static IWbemServices *svc;
static int wmi_open(void)
{
    IWbemLocator *loc = NULL;
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 0;
    if (FAILED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc))) return 0;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    HRESULT hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns); IWbemLocator_Release(loc);
    return SUCCEEDED(hr);
}
/* one property of instance 0 as text ("" when absent) */
static void wmi_one(const WCHAR *cls, const WCHAR *prop, char *val, int n)
{
    WCHAR q[160]; swprintf(q, 160, L"SELECT %ls FROM %ls", prop, cls);
    BSTR lang = SysAllocString(L"WQL"), bq = SysAllocString(q);
    IEnumWbemClassObject *en = NULL;
    val[0] = 0;
    if (svc && SUCCEEDED(IWbemServices_ExecQuery(svc, lang, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
        IWbemClassObject *o; ULONG got;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1) {
            VARIANT v; VariantInit(&v);
            if (SUCCEEDED(IWbemClassObject_Get(o, prop, 0, &v, NULL, NULL))) {
                if (V_VT(&v) == VT_BSTR) WideCharToMultiByte(CP_UTF8, 0, V_BSTR(&v), -1, val, n, NULL, NULL);
                else if (V_VT(&v) == VT_I4) snprintf(val, n, "%ld", (long)V_I4(&v));
                else if (V_VT(&v) == VT_UI4) snprintf(val, n, "%lu", (unsigned long)V_UI4(&v));
                else if (V_VT(&v) == VT_I2) snprintf(val, n, "%d", V_I2(&v));
                else if (V_VT(&v) == VT_UI2) snprintf(val, n, "%u", V_UI2(&v));
            }
            VariantClear(&v);
            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(lang); SysFreeString(bq);
}

static int reg_sz(HKEY root, const char *key, const char *name, char *val, DWORD n)
{
    val[0] = 0;
    return !RegGetValueA(root, key, name, RRF_RT_REG_SZ, NULL, val, &n);
}
static DWORD reg_dword(HKEY root, const char *key, const char *name)
{
    DWORD d = 0xFFFFFFFF, n = sizeof d;
    if (RegGetValueA(root, key, name, RRF_RT_REG_DWORD, NULL, &d, &n)) return 0xFFFFFFFF;
    return d;
}
static int has_ci(const char *s, const char *sub)
{
    size_t l = strlen(sub);
    for (; *s; s++) if (!_strnicmp(s, sub, l)) return 1;
    return 0;
}
static int has_ciw(const WCHAR *s, const WCHAR *sub)
{
    size_t l = wcslen(sub);
    for (; *s; s++) if (!_wcsnicmp(s, sub, l)) return 1;
    return 0;
}
static void trim(char *s)
{
    char *b = s; while (*b == ' ') b++;
    memmove(s, b, strlen(b) + 1);
    size_t l = strlen(s); while (l && s[l - 1] == ' ') s[--l] = 0;
}

/* ---------------------------------------------------------------- leak */
/* Public Wine APIs are intentionally exported by ntdll.dll and kernel32.dll; internal __wine_*,
 * opengl32's wglWine*, Titania's test hooks, and any cross-DLL wine_* leaks must stay absent. */
static int is_allowed_public_wine(const char *dll, const char *n)
{
    if (!_stricmp(dll, "ntdll.dll")) {
        return !strcmp(n, "wine_get_version") || !strcmp(n, "wine_get_build_id") ||
               !strcmp(n, "wine_get_host_version") || !strcmp(n, "wine_nt_to_unix_file_name") ||
               !strcmp(n, "wine_unix_to_nt_file_name") || !strcmp(n, "__wine_unix_call") ||
               !strcmp(n, "__wine_unix_call_dispatcher") || !strcmp(n, "__wine_dbg_get_channel_flags") ||
               !strcmp(n, "__wine_dbg_strdup") || !strcmp(n, "__wine_dbg_output") ||
               !strcmp(n, "__wine_dbg_header") || !strcmp(n, "__wine_dbg_write") ||
               !strcmp(n, "__wine_dbg_ftrace") || !strcmp(n, "__wine_get_unix_env") ||
               !strcmp(n, "__wine_set_unix_env");
    }
    if (!_stricmp(dll, "kernel32.dll")) {
        return !strcmp(n, "wine_get_unix_file_name") || !strcmp(n, "wine_get_dos_file_name");
    }
    if (!_stricmp(dll, "imm32.dll")) {
        return !strcmp(n, "__wine_ime_wnd_proc");
    }
    return 0;
}
static int foreign_name(const char *dll, const char *n)
{
    if (!strncmp(n, "wine_", 5) || !strncmp(n, "__wine_", 7)) return !is_allowed_public_wine(dll, n);
    return !strncmp(n, "wglWine", 7) || !strncmp(n, "Titania", 7);
}
static int foreign_listed(const char *dll, HMODULE m, char *first, size_t n)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!d->VirtualAddress) return 0;
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(b + d->VirtualAddress);
    DWORD *names = (DWORD *)(b + e->AddressOfNames);
    int c = 0;
    for (DWORD i = 0; i < e->NumberOfNames; i++)
        if (foreign_name(dll, (char *)b + names[i])) { if (!c++) snprintf(first, n, "%s", (char *)b + names[i]); }
    return c;
}
/* a key under root whose name says Wine (except exact Software\Wine), Proton, Titania, Linux or glibc */
static int foreign_keys(HKEY root, const char *path, REGSAM view, char *hit, size_t hn)
{
    HKEY k;
    if (RegOpenKeyExA(root, path, 0, KEY_READ | view, &k)) return 0;
    char name[256]; int c = 0;
    for (DWORD i = 0, nl = sizeof name; !RegEnumKeyExA(k, i, name, &nl, NULL, NULL, NULL, NULL); i++, nl = sizeof name) {
        if (!_stricmp(path, "Software") && !_stricmp(name, "Wine")) continue;
        if (!_strnicmp(name, "Wine", 4) || has_ci(name, "Proton") || has_ci(name, "Titania") ||
            has_ci(name, "Linux") || has_ci(name, "glibc")) { if (!c++) snprintf(hit, hn, "%s\\%s", path, name); }
    }
    RegCloseKey(k);
    return c;
}
static void leak(void)
{
    char hit[512];
    /* exports: every loaded builtin's directory and GetProcAddress (bug: opengl32's wglWine* DmaBuf names resolved) */
    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
        "opengl32.dll", "msvcrt.dll", "ucrtbase.dll", "ws2_32.dll", "shell32.dll", "ole32.dll", "winmm.dll", NULL };
    for (int i = 0; dlls[i]; i++) {
        HMODULE m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL);
        if (!m) continue;
        int c = foreign_listed(dlls[i], m, hit, sizeof hit);
        if (c) printf("FAIL: %s lists %d foreign names (%s)\n", dlls[i], c, hit);
        CHECK(!c);
    }
    static const struct { const char *dll, *fn; } public_wine[] = {
        { "ntdll.dll", "wine_get_version" }, { "ntdll.dll", "wine_get_build_id" },
        { "ntdll.dll", "wine_get_host_version" }, { "ntdll.dll", "wine_nt_to_unix_file_name" },
        { "ntdll.dll", "wine_unix_to_nt_file_name" },
        { "ntdll.dll", "__wine_unix_call" }, { "ntdll.dll", "__wine_unix_call_dispatcher" },
        { "ntdll.dll", "__wine_dbg_output" }, { "ntdll.dll", "__wine_dbg_write" },
        { "ntdll.dll", "__wine_get_unix_env" }, { "ntdll.dll", "__wine_set_unix_env" },
        { "kernel32.dll", "wine_get_unix_file_name" }, { "kernel32.dll", "wine_get_dos_file_name" } };
    for (size_t i = 0; i < sizeof public_wine / sizeof public_wine[0]; i++) {
        FARPROC f = GetProcAddress(GetModuleHandleA(public_wine[i].dll), public_wine[i].fn);
        if (!f) printf("FAIL: %s!%s missing\n", public_wine[i].dll, public_wine[i].fn);
        CHECK(f != NULL);
    }
    static const struct { const char *dll, *fn; } names[] = {
        { "ntdll.dll", "wine_server_call" },
        { "kernel32.dll", "wine_get_version" }, { "kernel32.dll", "__wine_unix_call" },
        { "kernel32.dll", "__wine_get_unix_env" }, { "kernelbase.dll", "wine_get_unix_file_name" },
        { "opengl32.dll", "wglWineDmaBufExportSupportedWINE" }, { "opengl32.dll", "wglWineExportDmaBufWINE" },
        { "opengl32.dll", "wglWineCloseDmaBufWINE" }, { "opengl32.dll", "wglWineHwndDmaBufOpenProducerWINE" },
        { "opengl32.dll", "wglWineHwndDmaBufPublishWINE" },
        { "kernel32.dll", "TitaniaRegionTest" } };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        SetLastError(0xdeadbeef);
        FARPROC f = GetProcAddress(GetModuleHandleA(names[i].dll), names[i].fn);
        if (f) printf("FAIL: %s!%s resolves\n", names[i].dll, names[i].fn);
        CHECK(!f && GetLastError() == ERROR_PROC_NOT_FOUND);
    }
    /* by ordinal-looking and case variants: still nothing, and the real names next to them still resolve */
    CHECK(!GetProcAddress(GetModuleHandleA("opengl32.dll"), "WGLWINEEXPORTDMABUFWINE"));
    CHECK(GetProcAddress(GetModuleHandleA("opengl32.dll"), "wglGetProcAddress") != NULL);
    CHECK(GetProcAddress(GetModuleHandleA("opengl32.dll"), "wglSwapMultipleBuffers") != NULL);
    CHECK(GetProcAddress(GetModuleHandleA("msvcrt.dll"), "malloc") != NULL);
    /* the registry: Software\Wine is intentionally present (consistent with public wine_get_version for the
     * official Linux/Proton anti-cheat allow-path), while Titania/Proton/Linux/other Wine* keys stay absent */
    HKEY k = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wine", 0, KEY_READ, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wine", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_SUCCESS);
    if (k) { RegCloseKey(k); k = NULL; }
    static const char *const roots[] = { "Software", "Software\\Microsoft", "Software\\Microsoft\\Windows\\CurrentVersion",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "System\\CurrentControlSet\\Services", "Software\\Classes\\CLSID", NULL };
    for (int i = 0; roots[i]; i++)
        for (int v = 0; v < 2; v++) {
            int c = foreign_keys(HKEY_LOCAL_MACHINE, roots[i], v ? KEY_WOW64_32KEY : KEY_WOW64_64KEY, hit, sizeof hit);
            if (c) printf("FAIL: HKLM\\%s\n", hit);
            CHECK(!c);
        }
    CHECK(!foreign_keys(HKEY_CURRENT_USER, "Software", 0, hit, sizeof hit));
    /* the environment block: no host-only variable, no Titania setting, no Wine setting (bug: WINEPREFIX, WINESERVER,
     * WINELOADER, WINEDLLPATH with their Unix paths, WINEDEBUG, WINEESYNC were passed on) */
    WCHAR *env = GetEnvironmentStringsW(), *p;
    CHECK(env != NULL);
    for (p = env; p && *p; p += wcslen(p) + 1) {
        static const WCHAR *const bad[] = { L"HOME=", L"XDG_", L"WAYLAND_", L"DISPLAY=", L"DBUS_", L"LD_", L"TITANIA_", L"WINEPREFIX=",
            L"WINESERVER=", L"WINELOADER=", L"WINEDLLPATH=", L"WINEDEBUG=", L"WINEESYNC=", L"WINE_", L"PWD=", L"USER=", L"SHELL=", NULL };
        if (!wcsncmp(p, L"WINE_TT_WANTED=", 15)) continue;   /* TITANIA_WINENV_ names it on purpose */
        for (int i = 0; bad[i]; i++)
            if (!_wcsnicmp(p, bad[i], wcslen(bad[i]))) { printf("FAIL: environment has %ls\n", p); fails++; }
    }
    if (env) FreeEnvironmentStringsW(env);
    char e[MAX_PATH];
    CHECK(GetEnvironmentVariableA("USERPROFILE", e, sizeof e) && !strncmp(e, "C:\\users\\", 9));
    SetLastError(0xdead); CHECK(GetEnvironmentVariableA("WINEDEBUG", e, sizeof e) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    SetLastError(0xdead); CHECK(GetEnvironmentVariableA("WINEPREFIX", NULL, 0) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    /* what the runner sets for Windows programs stays (DXVK_*, PROTON_*), and TITANIA_WINENV_ still gives a Wine name */
    CHECK(GetEnvironmentVariableA("DXVK_TT_TEST", e, sizeof e) && !strcmp(e, "1"));
    CHECK(GetEnvironmentVariableA("WINE_TT_WANTED", e, sizeof e) && !strcmp(e, "2"));
    CHECK(GetEnvironmentVariableA("WINEX", e, sizeof e) == 0);
    /* module paths: Windows paths, the builtins in C:\windows\system32 (Win11 26100 reports system32 on WoW64 too) */
    WCHAR sys[MAX_PATH], wow[MAX_PATH]; UINT sl = GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(sl > 3 && !_wcsicmp(sys, L"C:\\windows\\system32"));   /* system32 also in WOW64, as Windows */
    if (sizeof(void *) == 4) { UINT wl = GetSystemWow64DirectoryW(wow, MAX_PATH); CHECK(wl > 3 && !_wcsicmp(wow, L"C:\\windows\\syswow64")); }
    HMODULE mods[512]; DWORD need = 0;
    CHECK(EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need) && need >= 3 * sizeof(HMODULE));
    for (DWORD i = 0; i < need / sizeof(HMODULE) && i < 512; i++) {
        WCHAR f[MAX_PATH]; DWORD l = GetModuleFileNameW(mods[i], f, MAX_PATH);
        CHECK(l > 3 && f[1] == ':' && f[2] == '\\' && !wcschr(f, '/'));
        if (l > 3 && (f[1] != ':' || wcschr(f, '/'))) printf("FAIL: module %ls\n", f);
        WCHAR g[MAX_PATH]; CHECK(GetModuleFileNameExW(GetCurrentProcess(), mods[i], g, MAX_PATH) == l && !wcscmp(f, g));
        WCHAR mf[MAX_PATH]; DWORD ml = GetMappedFileNameW(GetCurrentProcess(), mods[i], mf, MAX_PATH);
        CHECK(ml > 0 && !wcsncmp(mf, L"\\Device\\", 8) && !wcschr(mf, '/'));
        if (!ml || wcsncmp(mf, L"\\Device\\", 8)) printf("FAIL: mapped (%lu) %ls\n", ml, ml ? mf : L"<empty>");
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    WCHAR f[MAX_PATH], want[MAX_PATH];
    swprintf(want, MAX_PATH, L"%ls\\kernel32.dll", sys);
    CHECK(GetModuleFileNameW(k32, f, MAX_PATH) && !_wcsicmp(f, want));
    if (_wcsicmp(f, want)) printf("FAIL: kernel32 at %ls\n", f);
    /* the loader's list (PEB->Ldr) says the same */
    {
        PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
        LIST_ENTRY *head = &peb->Ldr->InMemoryOrderModuleList; int n = 0, k32seen = 0;
        for (LIST_ENTRY *l = head->Flink; l != head && n < 512; l = l->Flink, n++) {
            LDR_DATA_TABLE_ENTRY *d = CONTAINING_RECORD(l, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            UNICODE_STRING *u = &d->FullDllName;
            CHECK(u->Length > 6 && u->Buffer[1] == ':' && !wmemchr(u->Buffer, '/', u->Length / 2));
            if (d->DllBase == (void *)k32) k32seen = !_wcsnicmp(u->Buffer, want, u->Length / 2) && u->Length / 2 == wcslen(want);
        }
        CHECK(n >= 3 && k32seen);
    }
    /* version resources: the builtins have one, Windows-like (Microsoft's company name). This program has no manifest: the file
     * version it is told is 6.2, the product version stays 10.0 (recorded on Windows 11 26100: RUN18 CE b6, RUN16) */
    static const char *const vdlls[] = { "kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "ws2_32.dll", NULL };
    for (int i = 0; vdlls[i]; i++) {
        char path[MAX_PATH]; GetModuleFileNameA(LoadLibraryA(vdlls[i]), path, MAX_PATH);
        DWORD h = 0, vs = GetFileVersionInfoSizeA(path, &h);
        if (!vs) printf("FAIL: no version resource in %s\n", path);
        CHECK(vs > 0);
        if (!vs) continue;
        void *vb = malloc(vs); VS_FIXEDFILEINFO *fi = NULL; UINT fl = 0;
        CHECK(GetFileVersionInfoA(path, 0, vs, vb));
        CHECK(VerQueryValueA(vb, "\\", (void **)&fi, &fl) && fi && fl == sizeof *fi);
        if (fi) CHECK(fi->dwSignature == 0xFEEF04BD && fi->dwFileVersionMS == MAKELONG(2, 6) && HIWORD(fi->dwFileVersionLS) == 26100 && fi->dwProductVersionMS == MAKELONG(0, 10));
        struct { WORD lang, cp; } *tr = NULL; UINT tl = 0;
        char *s = NULL; UINT n = 0;
        if (VerQueryValueA(vb, "\\VarFileInfo\\Translation", (void **)&tr, &tl) && tl >= 4) {
            char q[128]; snprintf(q, sizeof q, "\\StringFileInfo\\%04x%04x\\CompanyName", tr->lang, tr->cp);
            CHECK(VerQueryValueA(vb, q, (void **)&s, &n) && n && !strcmp(s, "Microsoft Corporation"));
            snprintf(q, sizeof q, "\\StringFileInfo\\%04x%04x\\ProductName", tr->lang, tr->cp);
            CHECK(VerQueryValueA(vb, q, (void **)&s, &n) && n && !has_ci(s, "Wine") && !has_ci(s, "Titania"));
            if (n && (has_ci(s, "Wine") || has_ci(s, "Titania"))) printf("FAIL: %s ProductName %s\n", vdlls[i], s);
        } else CHECK(!"no translation");
        free(vb);
    }
}

/* ---------------------------------------------------------------- version */
static void version(void)
{
    RTL_OSVERSIONINFOEXW rv = { sizeof rv };
    rgv_t rgv = (rgv_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    CHECK(rgv && !rgv(&rv));
    CHECK(rv.dwMajorVersion == 10 && rv.dwMinorVersion == 0 && rv.dwBuildNumber >= 19041 && rv.dwPlatformId == VER_PLATFORM_WIN32_NT);
    CHECK(rv.wProductType == VER_NT_WORKSTATION && !rv.szCSDVersion[0]);
    /* RtlGetVersion with the old (non-Ex) size fills only that part */
    RTL_OSVERSIONINFOW small; memset(&small, 0xcc, sizeof small); small.dwOSVersionInfoSize = sizeof small;
    CHECK(rgv && !rgv((RTL_OSVERSIONINFOEXW *)&small) && small.dwBuildNumber == rv.dwBuildNumber && small.dwMajorVersion == 10);
    /* KUSER_SHARED_DATA */
    const BYTE *ku = (const BYTE *)0x7FFE0000;
    CHECK(*(ULONG *)(ku + 0x26C) == rv.dwMajorVersion && *(ULONG *)(ku + 0x270) == rv.dwMinorVersion);
    CHECK(*(ULONG *)(ku + 0x260) == rv.dwBuildNumber);   /* NtBuildNumber */
    CHECK(*(ULONG *)(ku + 0x264) == VER_NT_WORKSTATION);  /* NtProductType */
    CHECK(*(BYTE *)(ku + 0x268) == 1);                    /* ProductTypeIsValid */
    /* the PEB holds the real version (what RtlGetVersion reads) */
    const BYTE *peb = (const BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
#ifdef _WIN64
    const size_t po = 0x118;
#else
    const size_t po = 0xA4;
#endif
    CHECK(*(ULONG *)(peb + po) == rv.dwMajorVersion && *(ULONG *)(peb + po + 4) == rv.dwMinorVersion);
    CHECK(*(USHORT *)(peb + po + 8) == (USHORT)rv.dwBuildNumber && *(ULONG *)(peb + po + 12) == VER_PLATFORM_WIN32_NT);
    /* GetVersionEx: a program without a manifest is told 6.2.9200 (recorded for these lines on Windows 11 26100) */
    OSVERSIONINFOEXA va = { sizeof va };
    CHECK(GetVersionExA((OSVERSIONINFOA *)&va) && va.dwMajorVersion == 6 && va.dwMinorVersion == 2
          && va.dwBuildNumber == 9200 && va.dwPlatformId == 2 && va.wProductType == VER_NT_WORKSTATION && !va.szCSDVersion[0]);
    OSVERSIONINFOW vw; memset(&vw, 0xcc, sizeof vw); vw.dwOSVersionInfoSize = sizeof vw;
    CHECK(GetVersionExW(&vw) && vw.dwMajorVersion == 6 && vw.dwMinorVersion == 2 && vw.dwBuildNumber == 9200 && !vw.szCSDVersion[0] && vw.dwOSVersionInfoSize == sizeof vw);
    DWORD gv = GetVersion();
    CHECK(LOBYTE(LOWORD(gv)) == va.dwMajorVersion && HIBYTE(LOWORD(gv)) == va.dwMinorVersion && HIWORD(gv) == va.dwBuildNumber);
    /* the registry */
    const char *cv = "Software\\Microsoft\\Windows NT\\CurrentVersion";
    char a[128], b[128];
    CHECK(reg_dword(HKEY_LOCAL_MACHINE, cv, "CurrentMajorVersionNumber") == rv.dwMajorVersion);
    CHECK(reg_dword(HKEY_LOCAL_MACHINE, cv, "CurrentMinorVersionNumber") == rv.dwMinorVersion);
    snprintf(b, sizeof b, "%lu", (unsigned long)rv.dwBuildNumber);
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuildNumber", a, sizeof a) && !strcmp(a, b));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuild", a, sizeof a) && !strcmp(a, b));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "CurrentVersion", a, sizeof a) && !strcmp(a, "6.3"));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "ProductName", a, sizeof a) && !strncmp(a, "Windows 10", 10));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "CurrentType", a, sizeof a) && !strcmp(a, "Multiprocessor Free"));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "DisplayVersion", a, sizeof a) && a[0]);
    CHECK(reg_dword(HKEY_LOCAL_MACHINE, cv, "UBR") != 0xFFFFFFFF);
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cv, "BuildLabEx", a, sizeof a) && strstr(a, ".amd64fre."));   /* 19041.1...: 19045 is an enablement package */
    /* the 32-bit view says the same */
    HKEY k;
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, cv, 0, KEY_READ | KEY_WOW64_32KEY, &k));
    DWORD n = sizeof a; CHECK(!RegQueryValueExA(k, "CurrentBuildNumber", NULL, NULL, (BYTE *)a, &n) && !strcmp(a, b));
    RegCloseKey(k);
    /* WMI */
    if (wmi_open()) {
        char want[64]; snprintf(want, sizeof want, "10.0.%lu", (unsigned long)rv.dwBuildNumber);
        wmi_one(L"Win32_OperatingSystem", L"Version", a, sizeof a); CHECK(!strcmp(a, want));
        if (strcmp(a, want)) printf("FAIL: WMI Version %s, want %s\n", a, want);
        wmi_one(L"Win32_OperatingSystem", L"BuildNumber", a, sizeof a); CHECK(!strcmp(a, b));
        wmi_one(L"Win32_OperatingSystem", L"Caption", a, sizeof a); CHECK(!strncmp(a, "Microsoft Windows 1", 19) && !has_ci(a, "Wine"));
        wmi_one(L"Win32_OperatingSystem", L"OSArchitecture", a, sizeof a); CHECK(!strcmp(a, "64-bit"));
    } else CHECK(!"WMI");
    /* errors: any other size fails and writes nothing (bug: TRUE, and memset of dwOSVersionInfoSize bytes: a size
     * larger than the structure overwrote what follows it) */
    struct { OSVERSIONINFOEXA v; BYTE guard[64]; } g;
    static const DWORD sizes[] = { 0, 1, sizeof(OSVERSIONINFOA) - 1, sizeof(OSVERSIONINFOA) + 1, sizeof(OSVERSIONINFOEXA) + 1, sizeof g, 0xFFFFFFFF };
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        memset(&g, 0xcc, sizeof g); g.v.dwOSVersionInfoSize = sizes[i];
        SetLastError(0xdead); CHECK(!GetVersionExA((OSVERSIONINFOA *)&g.v) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        CHECK(g.v.dwMajorVersion == 0xcccccccc && g.guard[0] == 0xcc && g.guard[63] == 0xcc);
        SetLastError(0xdead); CHECK(!GetVersionExW((OSVERSIONINFOW *)&g.v) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    }
    /* RtlGetVersion: the Ex fields only for exactly the Ex size, nothing past the structure; any other size (0, too
     * small, oversized) still succeeds with the base fields (bug: sizes below the base structure failed and left
     * the version 0.0 for callers that forget the size and ignore the status) */
    struct { RTL_OSVERSIONINFOEXW v; BYTE guard[64]; } r;
    memset(&r, 0xcc, sizeof r); r.v.dwOSVersionInfoSize = sizeof r.v;
    CHECK(rgv && !rgv(&r.v) && r.v.dwBuildNumber == rv.dwBuildNumber && r.v.wProductType == VER_NT_WORKSTATION && r.v.wServicePackMajor == 0 && r.guard[0] == 0xcc);
    memset(&r, 0xcc, sizeof r); r.v.dwOSVersionInfoSize = sizeof r;
    CHECK(rgv && !rgv(&r.v) && r.v.dwBuildNumber == rv.dwBuildNumber && r.v.dwOSVersionInfoSize == sizeof r && r.v.wProductType == 0xcc && r.guard[0] == 0xcc && r.guard[63] == 0xcc);
    memset(&r, 0xcc, sizeof r); r.v.dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);
    CHECK(rgv && !rgv(&r.v) && r.v.dwMajorVersion == 10 && r.v.wServicePackMajor == 0xcccc && r.v.wProductType == 0xcc);
    static const DWORD odd[] = { 0, 1, 8, sizeof(RTL_OSVERSIONINFOW) - 1, sizeof(RTL_OSVERSIONINFOEXW) - 1, 0xffffffff };
    for (int i = 0; i < (int)(sizeof odd / sizeof *odd); i++) {
        memset(&r, 0xcc, sizeof r); r.v.dwOSVersionInfoSize = odd[i];
        CHECK(rgv && !rgv(&r.v) && r.v.dwOSVersionInfoSize == odd[i] && r.v.dwMajorVersion == 10 && r.v.dwMinorVersion == 0
              && r.v.dwBuildNumber == rv.dwBuildNumber && r.v.dwPlatformId == VER_PLATFORM_WIN32_NT && !r.v.szCSDVersion[0]
              && r.v.wServicePackMajor == 0xcccc && r.v.wProductType == 0xcc && r.guard[0] == 0xcc);
    }
    { RTL_OSVERSIONINFOW z = { 0 };   /* the zeroed structure without its size */
      CHECK(rgv && !rgv((RTL_OSVERSIONINFOEXW *)&z) && z.dwMajorVersion == 10 && z.dwBuildNumber == rv.dwBuildNumber); }
}

/* ---------------------------------------------------------------- memory */
typedef struct { ULONG Reserved; ULONG TimerResolution; ULONG PageSize; ULONG NumberOfPhysicalPages; ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber; ULONG AllocationGranularity; ULONG_PTR MinimumUserModeAddress; ULONG_PTR MaximumUserModeAddress;
    ULONG_PTR ActiveProcessorsAffinityMask; CCHAR NumberOfProcessors; } SBI;
static int close_to(ULONGLONG a, ULONGLONG b, ULONGLONG tol) { return a > b ? a - b <= tol : b - a <= tol; }
/* v was read between a and b: what other programs take or give back meanwhile moves a and b too */
static int between(ULONGLONG v, ULONGLONG a, ULONGLONG b, ULONGLONG tol) { return (v >= a && v <= b) || (v >= b && v <= a) || close_to(v, a, tol) || close_to(v, b, tol); }
static void memory(void)
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    CHECK(si.dwPageSize == 4096 && si.dwAllocationGranularity == 65536);
    SBI sbi; ULONG got = 0;
    CHECK(!qsi(0 /* SystemBasicInformation */, &sbi, sizeof sbi, &got) && got == sizeof sbi);
    CHECK(sbi.PageSize == si.dwPageSize && sbi.AllocationGranularity == si.dwAllocationGranularity);
    CHECK(sbi.MinimumUserModeAddress == (ULONG_PTR)si.lpMinimumApplicationAddress && sbi.MaximumUserModeAddress == (ULONG_PTR)si.lpMaximumApplicationAddress);
    CHECK((ULONG)sbi.NumberOfProcessors == si.dwNumberOfProcessors && sbi.ActiveProcessorsAffinityMask == si.dwActiveProcessorMask);
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms));
    CHECK((ULONGLONG)sbi.NumberOfPhysicalPages * sbi.PageSize == ms.ullTotalPhys);
    if ((ULONGLONG)sbi.NumberOfPhysicalPages * sbi.PageSize != ms.ullTotalPhys)
        printf("FAIL: SBI %llu vs GlobalMemoryStatusEx %llu\n", (ULONGLONG)sbi.NumberOfPhysicalPages * sbi.PageSize, ms.ullTotalPhys);
    PERFORMANCE_INFORMATION pi = { sizeof pi };
    CHECK(GetPerformanceInfo(&pi, sizeof pi));
    MEMORYSTATUSEX m1 = { sizeof m1 }, m2 = { sizeof m2 }; PERFORMANCE_INFORMATION p2 = { sizeof p2 };   /* the same again, behind each other source */
    CHECK(GlobalMemoryStatusEx(&m1));
    CHECK(pi.PageSize == si.dwPageSize);
    CHECK((ULONGLONG)pi.PhysicalTotal * pi.PageSize == ms.ullTotalPhys);
    if ((ULONGLONG)pi.PhysicalTotal * pi.PageSize != ms.ullTotalPhys) printf("FAIL: PhysicalTotal %llu pages vs %llu\n", (ULONGLONG)pi.PhysicalTotal, ms.ullTotalPhys);
    CHECK((ULONGLONG)pi.CommitLimit * pi.PageSize == ms.ullTotalPageFile);
    if ((ULONGLONG)pi.CommitLimit * pi.PageSize != ms.ullTotalPageFile) printf("FAIL: CommitLimit %llu vs TotalPageFile %llu\n", (ULONGLONG)pi.CommitLimit * pi.PageSize, ms.ullTotalPageFile);
    const ULONGLONG tol = 256ull << 20;   /* other processes allocate between the calls */
    CHECK(between((ULONGLONG)pi.PhysicalAvailable * pi.PageSize, ms.ullAvailPhys, m1.ullAvailPhys, tol));
    CHECK(between((ULONGLONG)(pi.CommitLimit - pi.CommitTotal) * pi.PageSize, ms.ullAvailPageFile, m1.ullAvailPageFile, tol));
    if (!between((ULONGLONG)(pi.CommitLimit - pi.CommitTotal) * pi.PageSize, ms.ullAvailPageFile, m1.ullAvailPageFile, tol))
        printf("FAIL: commit avail %llu vs AvailPageFile %llu\n", (ULONGLONG)(pi.CommitLimit - pi.CommitTotal) * pi.PageSize, ms.ullAvailPageFile);
    CHECK(pi.CommitPeak >= pi.CommitTotal && pi.CommitLimit >= pi.CommitTotal && pi.PhysicalTotal >= pi.PhysicalAvailable);
    CHECK(pi.ProcessCount >= 1 && pi.ThreadCount >= pi.ProcessCount && pi.HandleCount > 0);
    CHECK(ms.dwMemoryLoad == (DWORD)((ms.ullTotalPhys - ms.ullAvailPhys) * 100 / ms.ullTotalPhys) || close_to(ms.dwMemoryLoad, (ms.ullTotalPhys - ms.ullAvailPhys) * 100 / ms.ullTotalPhys, 2));
    CHECK(ms.ullTotalVirtual == (ULONGLONG)(ULONG_PTR)si.lpMaximumApplicationAddress + 1 - 0x10000);
    if (ms.ullTotalVirtual != (ULONGLONG)(ULONG_PTR)si.lpMaximumApplicationAddress + 1 - 0x10000) printf("FAIL: TotalVirtual %llx max %p\n", ms.ullTotalVirtual, si.lpMaximumApplicationAddress);
    CHECK(ms.ullAvailVirtual <= ms.ullTotalVirtual && ms.ullAvailVirtual > 0);
    /* SystemPerformanceInformation (pages): commit limit/total as GetPerformanceInfo */
    BYTE sp[0x200]; got = 0;
    CHECK(GetPerformanceInfo(&pi, sizeof pi) && GlobalMemoryStatusEx(&m1));
    CHECK(!qsi(2 /* SystemPerformanceInformation */, sp, sizeof sp, &got) && got >= 0x138);
    ULONG avail = *(ULONG *)(sp + 44), committed = *(ULONG *)(sp + 48), limit = *(ULONG *)(sp + 52);
    CHECK((SIZE_T)limit == pi.CommitLimit);
    if ((SIZE_T)limit != pi.CommitLimit) printf("FAIL: SPI limit %lu vs %lu\n", (unsigned long)limit, (unsigned long)pi.CommitLimit);
    CHECK(GetPerformanceInfo(&p2, sizeof p2) && GlobalMemoryStatusEx(&m2));
    CHECK(between((ULONGLONG)committed * 4096, (ULONGLONG)pi.CommitTotal * 4096, (ULONGLONG)p2.CommitTotal * 4096, tol));
    CHECK(between((ULONGLONG)avail * 4096, m1.ullAvailPhys, m2.ullAvailPhys, tol));
    /* KUSER_SHARED_DATA NumberOfPhysicalPages */
    CHECK(*(ULONG *)(0x7FFE0000 + 0x2E8) == sbi.NumberOfPhysicalPages);
    /* GetPhysicallyInstalledSystemMemory (KB): at least what the OS sees */
    ULONGLONG kb = 0;
    CHECK(GetPhysicallyInstalledSystemMemory(&kb) && kb * 1024 >= ms.ullTotalPhys);
    /* WMI */
    if (wmi_open()) {
        char a[64];
        wmi_one(L"Win32_ComputerSystem", L"TotalPhysicalMemory", a, sizeof a);
        CHECK(_strtoui64(a, NULL, 10) == ms.ullTotalPhys);
        if (_strtoui64(a, NULL, 10) != ms.ullTotalPhys) printf("FAIL: WMI TotalPhysicalMemory %s vs %llu\n", a, ms.ullTotalPhys);
        wmi_one(L"Win32_OperatingSystem", L"TotalVisibleMemorySize", a, sizeof a);
        CHECK(_strtoui64(a, NULL, 10) == ms.ullTotalPhys / 1024);
        if (_strtoui64(a, NULL, 10) != ms.ullTotalPhys / 1024) printf("FAIL: WMI TotalVisibleMemorySize %s vs %llu\n", a, ms.ullTotalPhys / 1024);
        CHECK(GlobalMemoryStatusEx(&m1));
        wmi_one(L"Win32_OperatingSystem", L"FreePhysicalMemory", a, sizeof a);
        CHECK(GlobalMemoryStatusEx(&m2));
        CHECK(between(_strtoui64(a, NULL, 10) * 1024, m1.ullAvailPhys, m2.ullAvailPhys, tol));
        wmi_one(L"Win32_OperatingSystem", L"TotalVirtualMemorySize", a, sizeof a);
        CHECK(_strtoui64(a, NULL, 10) == ms.ullTotalPageFile / 1024);
        if (_strtoui64(a, NULL, 10) != ms.ullTotalPageFile / 1024) printf("FAIL: WMI TotalVirtualMemorySize %s vs %llu\n", a, ms.ullTotalPageFile / 1024);
    } else CHECK(!"WMI");
    /* errors: wrong sizes */
    MEMORYSTATUSEX bad = { sizeof bad - 1 };
    SetLastError(0xdead); CHECK(!GlobalMemoryStatusEx(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead); CHECK(!GetPerformanceInfo(&pi, sizeof pi - 1) && GetLastError() == ERROR_BAD_LENGTH);
    CHECK(qsi(0, &sbi, sizeof sbi - 1, &got) == (NTSTATUS)0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */);
    /* GlobalMemoryStatus (the old one): capped values, 32-bit fields */
    MEMORYSTATUS old = { 0 }; GlobalMemoryStatus(&old);
    CHECK(old.dwLength == sizeof old && old.dwTotalPhys > 0 && old.dwTotalPhys <= ms.ullTotalPhys && old.dwTotalPageFile <= ms.ullTotalPageFile);
}

/* memfake: tests/run_tests.sh's /proc/meminfo stand-in (TITANIA_TEST_MEMINFO): 8 GiB, 4 GiB available, 2 GiB swap,
 * 3 GiB committed. Every API reports exactly these (bug: GlobalMemoryStatusEx's page file was RAM + swap and available
 * + free swap from sysinfo, SystemBasicInformation and WMI read sysinfo, WMI's free memory was MemFree) */
static void memfake(void)
{
    const ULONGLONG gib = 1ull << 30, total = 8 * gib, avail = 4 * gib, limit = 10 * gib, charge = 3 * gib;
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms));
    CHECK(ms.ullTotalPhys == total && ms.ullAvailPhys == avail && ms.dwMemoryLoad == 50);
    CHECK(ms.ullTotalPageFile == limit && ms.ullAvailPageFile == limit - charge);
    if (ms.ullTotalPageFile != limit || ms.ullAvailPageFile != limit - charge) printf("FAIL: page file %llu/%llu\n", ms.ullAvailPageFile, ms.ullTotalPageFile);
    PERFORMANCE_INFORMATION pi = { sizeof pi };
    CHECK(GetPerformanceInfo(&pi, sizeof pi));
    CHECK(pi.PhysicalTotal == total / 4096 && pi.PhysicalAvailable == avail / 4096 && pi.CommitLimit == limit / 4096 && pi.CommitTotal == charge / 4096);
    CHECK(pi.SystemCache == 2 * gib / 4096);
    SBI sbi; ULONG got = 0;
    CHECK(!qsi(0, &sbi, sizeof sbi, &got) && sbi.NumberOfPhysicalPages == total / 4096);
    BYTE sp[0x200];
    CHECK(!qsi(2, sp, sizeof sp, &got) && *(ULONG *)(sp + 44) == avail / 4096 && *(ULONG *)(sp + 48) == charge / 4096 && *(ULONG *)(sp + 52) == limit / 4096);
    CHECK(*(ULONG *)(0x7FFE0000 + 0x2E8) == total / 4096);
    if (wmi_open()) {
        char a[64];
        wmi_one(L"Win32_ComputerSystem", L"TotalPhysicalMemory", a, sizeof a); CHECK(_strtoui64(a, NULL, 10) == total);
        wmi_one(L"Win32_OperatingSystem", L"TotalVisibleMemorySize", a, sizeof a); CHECK(_strtoui64(a, NULL, 10) == total / 1024);
        wmi_one(L"Win32_OperatingSystem", L"FreePhysicalMemory", a, sizeof a); CHECK(_strtoui64(a, NULL, 10) == avail / 1024);
        wmi_one(L"Win32_OperatingSystem", L"TotalVirtualMemorySize", a, sizeof a); CHECK(_strtoui64(a, NULL, 10) == limit / 1024);
        wmi_one(L"Win32_OperatingSystem", L"FreeVirtualMemory", a, sizeof a); CHECK(_strtoui64(a, NULL, 10) == (limit - charge) / 1024);
    } else CHECK(!"WMI");
    /* NUMA node 0, installed memory, memory resource notifications: the same figures (bug: sysinfo's MemFree, and the
     * notifications' own read) */
    ULONGLONG nb = 0; CHECK(GetNumaAvailableMemoryNodeEx(0, &nb) && nb == avail);
    nb = 0; CHECK(GetNumaAvailableMemoryNode(0, (PULONGLONG)&nb) && nb == avail);
    SetLastError(0xdead); CHECK(!GetNumaAvailableMemoryNodeEx(1, &nb) && GetLastError() == ERROR_INVALID_PARAMETER);
    ULONGLONG kb = 0; CHECK(GetPhysicallyInstalledSystemMemory(&kb) && kb == total / 1024);
    SetLastError(0xdead); CHECK(!GetPhysicallyInstalledSystemMemory(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE lo = CreateMemoryResourceNotification(LowMemoryResourceNotification), hi = CreateMemoryResourceNotification(HighMemoryResourceNotification);
    BOOL st = TRUE;
    CHECK(lo && QueryMemoryResourceNotification(lo, &st) && !st);   /* 50 % available: neither low nor high */
    st = TRUE; CHECK(hi && QueryMemoryResourceNotification(hi, &st) && !st);
    CloseHandle(lo); CloseHandle(hi);
}

/* memover: a swapless machine whose Committed_AS (12 GiB) stands beyond its 8 GiB of RAM, 4 GiB available. Windows
 * would not charge Linux' overcommitted mappings: the charge is clamped so that what is left of the limit equals what
 * is free (bug: ullAvailPageFile 0 next to 4 GiB of ullAvailPhys; games shrink budgets or refuse to start) */
static void memover(void)
{
    const ULONGLONG gib = 1ull << 30, total = 8 * gib, avail = 4 * gib;
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms));
    CHECK(ms.ullTotalPhys == total && ms.ullAvailPhys == avail && ms.ullTotalPageFile == total && ms.ullAvailPageFile == avail);
    if (ms.ullAvailPageFile != avail) printf("FAIL: page file %llu/%llu\n", ms.ullAvailPageFile, ms.ullTotalPageFile);
    PERFORMANCE_INFORMATION pi = { sizeof pi };
    CHECK(GetPerformanceInfo(&pi, sizeof pi));
    CHECK(pi.CommitLimit == total / 4096 && pi.CommitTotal == (total - avail) / 4096 && pi.CommitTotal <= pi.CommitLimit);
    BYTE sp[0x200]; ULONG got = 0;
    CHECK(!qsi(2, sp, sizeof sp, &got) && *(ULONG *)(sp + 44) == avail / 4096 && *(ULONG *)(sp + 48) == (total - avail) / 4096 && *(ULONG *)(sp + 52) == total / 4096);
}

/* ---------------------------------------------------------------- cpu */
static int popcount_ptr(ULONG_PTR m) { int c = 0; while (m) { c += m & 1; m >>= 1; } return c; }
static void cpu(void)
{
    unsigned r[4], brandw[12];
    char vendor[13], brand[49];
    __cpuid(0, r[0], r[1], r[2], r[3]);
    memcpy(vendor, &r[1], 4); memcpy(vendor + 4, &r[3], 4); memcpy(vendor + 8, &r[2], 4); vendor[12] = 0;
    __cpuid(0x80000002, brandw[0], brandw[1], brandw[2], brandw[3]);
    __cpuid(0x80000003, brandw[4], brandw[5], brandw[6], brandw[7]);
    __cpuid(0x80000004, brandw[8], brandw[9], brandw[10], brandw[11]);
    memcpy(brand, brandw, 48); brand[48] = 0; trim(brand);
    const char *cp0 = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    char a[128];
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cp0, "VendorIdentifier", a, sizeof a) && !strcmp(a, vendor));
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, cp0, "ProcessorNameString", a, sizeof a));
    trim(a); CHECK(!strcmp(a, brand));
    if (strcmp(a, brand)) printf("FAIL: ProcessorNameString '%s' vs CPUID '%s'\n", a, brand);
    /* processor counts: every API, the same */
    SYSTEM_INFO si, ni; GetSystemInfo(&si); GetNativeSystemInfo(&ni);
    DWORD n = si.dwNumberOfProcessors;
    CHECK(n >= 1 && popcount_ptr(si.dwActiveProcessorMask) == (int)n);
    CHECK(ni.dwNumberOfProcessors == n);
    CHECK(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) == n && GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS) >= n);
    CHECK(*(ULONG *)(0x7FFE0000 + 0x3C0) == n);   /* KUSER ActiveProcessorCount */
    DWORD lb = 0;
    CHECK(!GetLogicalProcessorInformation(NULL, &lb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && lb && lb % sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION) == 0);
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION *lpi = malloc(lb);
    int lcores = 0, llog = 0, lpk = 0;
    CHECK(GetLogicalProcessorInformation(lpi, &lb));
    for (DWORD i = 0; i < lb / sizeof *lpi; i++) {
        if (lpi[i].Relationship == RelationProcessorCore) { lcores++; llog += popcount_ptr(lpi[i].ProcessorMask); }
        if (lpi[i].Relationship == RelationProcessorPackage) lpk++;
    }
    free(lpi);
    CHECK(llog == (int)n && lcores >= 1 && lcores <= llog && lpk >= 1);
    DWORD xb = 0;
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &xb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *xp = malloc(xb); int xcores = 0, xlog = 0;
    CHECK(GetLogicalProcessorInformationEx(RelationProcessorCore, (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)xp, &xb));
    for (DWORD o = 0; o < xb;) {
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *x = (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)(xp + o);
        if (!x->Size) break;
        xcores++; xlog += popcount_ptr(x->Processor.GroupMask[0].Mask);
        o += x->Size;
    }
    free(xp);
    CHECK(xcores == lcores && xlog == (int)n);
    /* registry: one CentralProcessor key per logical processor */
    HKEY k; DWORD subs = 0;
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor", 0, KEY_READ, &k));
    CHECK(!RegQueryInfoKeyA(k, NULL, NULL, NULL, &subs, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && subs == n);
    if (subs != n) printf("FAIL: %lu CentralProcessor keys, %lu processors\n", (unsigned long)subs, (unsigned long)n);
    RegCloseKey(k);
    char last[96]; snprintf(last, sizeof last, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%lu", (unsigned long)n - 1);
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, last, "ProcessorNameString", a, sizeof a));
    CHECK(reg_dword(HKEY_LOCAL_MACHINE, last, "~MHz") == reg_dword(HKEY_LOCAL_MACHINE, cp0, "~MHz"));
    /* the environment */
    CHECK(GetEnvironmentVariableA("NUMBER_OF_PROCESSORS", a, sizeof a) && (DWORD)atoi(a) == n);
    /* architecture: WOW64 reports x86 to the program, AMD64 natively */
    CHECK(ni.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 && ni.dwProcessorType == PROCESSOR_AMD_X8664);
    CHECK(si.wProcessorLevel == ni.wProcessorLevel && si.wProcessorRevision == ni.wProcessorRevision);
    BOOL wow = FALSE; CHECK(IsWow64Process(GetCurrentProcess(), &wow));
    if (sizeof(void *) == 4) {
        CHECK(wow && si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL && si.dwProcessorType == PROCESSOR_INTEL_PENTIUM);
        CHECK((ULONG_PTR)si.lpMaximumApplicationAddress == 0x7FFEFFFF || (ULONG_PTR)si.lpMaximumApplicationAddress == 0xFFFEFFFF);
        CHECK((ULONG_PTR)ni.lpMaximumApplicationAddress == 0xFFFEFFFF);   /* the 64-bit limit cut to 32 bits: golden p10.wow64.sysinfo.max_addr_low32 */
        CHECK(GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE", a, sizeof a) && !strcmp(a, "x86"));
        CHECK(GetEnvironmentVariableA("PROCESSOR_ARCHITEW6432", a, sizeof a) && !strcmp(a, "AMD64"));
    } else {
        CHECK(!wow && si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 && si.dwProcessorType == PROCESSOR_AMD_X8664);
        CHECK((ULONG_PTR)si.lpMaximumApplicationAddress == 0x7FFFFFFEFFFF && ni.lpMaximumApplicationAddress == si.lpMaximumApplicationAddress);
        CHECK(GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE", a, sizeof a) && !strcmp(a, "AMD64"));
        CHECK(!GetEnvironmentVariableA("PROCESSOR_ARCHITEW6432", a, sizeof a));
    }
    /* WMI */
    if (wmi_open()) {
        wmi_one(L"Win32_Processor", L"Name", a, sizeof a); CHECK(!strcmp(a, brand));
        if (strcmp(a, brand)) printf("FAIL: WMI Name '%s' vs '%s'\n", a, brand);
        wmi_one(L"Win32_Processor", L"Manufacturer", a, sizeof a); CHECK(!strcmp(a, vendor));
        wmi_one(L"Win32_Processor", L"NumberOfLogicalProcessors", a, sizeof a); CHECK((DWORD)atoi(a) == n);
        if ((DWORD)atoi(a) != n) printf("FAIL: WMI NumberOfLogicalProcessors %s vs %lu\n", a, (unsigned long)n);
        wmi_one(L"Win32_Processor", L"NumberOfCores", a, sizeof a); CHECK(atoi(a) == lcores / lpk);
        if (atoi(a) != lcores / lpk) printf("FAIL: WMI NumberOfCores %s vs %d\n", a, lcores / lpk);
        wmi_one(L"Win32_ComputerSystem", L"NumberOfLogicalProcessors", a, sizeof a); CHECK((DWORD)atoi(a) == n);
        wmi_one(L"Win32_ComputerSystem", L"NumberOfProcessors", a, sizeof a); CHECK(atoi(a) == lpk);
        wmi_one(L"Win32_Processor", L"Architecture", a, sizeof a); CHECK(atoi(a) == 9);
        /* the machine's values, also in a WOW64 process (bug: 32 and "X86-based PC" there) */
        wmi_one(L"Win32_Processor", L"AddressWidth", a, sizeof a); CHECK(atoi(a) == 64);
        wmi_one(L"Win32_ComputerSystem", L"SystemType", a, sizeof a); CHECK(!strcmp(a, "x64-based PC"));
    } else CHECK(!"WMI");
    /* errors */
    lb = 1; SetLastError(0xdead);
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION one;
    CHECK(!GetLogicalProcessorInformation(&one, &lb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && lb >= sizeof one);
    SetLastError(0xdead); CHECK(!GetLogicalProcessorInformation(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
}

int main(int argc, char **argv)
{
    qsi = (qsi_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    const char *cmd = argc > 1 ? argv[1] : "";
    if (!strcmp(cmd, "leak")) leak();
    else if (!strcmp(cmd, "version")) version();
    else if (!strcmp(cmd, "memory")) memory();
    else if (!strcmp(cmd, "memfake")) memfake();
    else if (!strcmp(cmd, "memover")) memover();
    else if (!strcmp(cmd, "cpu")) cpu();
    else { printf("usage: presentation leak|version|memory|memfake|memover|cpu\n"); return 2; }
    for (char *c = (char *)cmd; *c; c++) *c = (char)(*c - 32 * (*c >= 'a' && *c <= 'z'));
    printf(fails ? "PRESENTATION %s FAILED (%d)\n" : "PRESENTATION %s OK\n", cmd, fails);
    return fails != 0;
}
