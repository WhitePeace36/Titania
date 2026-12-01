/* Shell defaults of a fresh Windows profile that programs and installers read directly:
 * ...\Explorer\User Shell Folders and Shell Folders (HKCU and HKLM) consistent with
 * SHGetFolderPath/SHGetKnownFolderPath, folders redirected through User Shell Folders.
 * "verify-cache": the child half of the redirection test (the Shell Folders cache follows a
 * redirected folder in a new process). */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <shlobj.h>
#include <knownfolders.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define USF L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"
#define SF L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders"

/* a string value: type and data; FALSE when missing */
static BOOL get_value(HKEY root, const WCHAR *key, const WCHAR *name, DWORD *type, WCHAR *out, DWORD chars)
{
    DWORD len = chars * sizeof(WCHAR);
    return RegGetValueW(root, key, name, RRF_RT_ANY | RRF_NOEXPAND, type, out, &len) == ERROR_SUCCESS;
}

static void test_shell_folders(void)
{
    static const struct { int csidl; BOOL common; const WCHAR *name, *raw; } folders[] = {
        { CSIDL_APPDATA, FALSE, L"AppData", L"%USERPROFILE%\\AppData\\Roaming" },
        { CSIDL_LOCAL_APPDATA, FALSE, L"Local AppData", L"%USERPROFILE%\\AppData\\Local" },
        { CSIDL_PERSONAL, FALSE, L"Personal", L"%USERPROFILE%\\Documents" },
        { CSIDL_DESKTOPDIRECTORY, FALSE, L"Desktop", L"%USERPROFILE%\\Desktop" },
        { CSIDL_MYPICTURES, FALSE, L"My Pictures", L"%USERPROFILE%\\Pictures" },
        { CSIDL_MYMUSIC, FALSE, L"My Music", L"%USERPROFILE%\\Music" },
        { CSIDL_MYVIDEO, FALSE, L"My Video", L"%USERPROFILE%\\Videos" },
        { CSIDL_FAVORITES, FALSE, L"Favorites", L"%USERPROFILE%\\Favorites" },
        { CSIDL_STARTMENU, FALSE, L"Start Menu", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu" },
        { CSIDL_PROGRAMS, FALSE, L"Programs", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs" },
        { CSIDL_STARTUP, FALSE, L"Startup", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
        { CSIDL_RECENT, FALSE, L"Recent", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Recent" },
        { CSIDL_SENDTO, FALSE, L"SendTo", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\SendTo" },
        { CSIDL_TEMPLATES, FALSE, L"Templates", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Templates" },
        { CSIDL_INTERNET_CACHE, FALSE, L"Cache", L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCache" },
        { CSIDL_COOKIES, FALSE, L"Cookies", L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCookies" },
        { CSIDL_HISTORY, FALSE, L"History", L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\History" },
        { CSIDL_NETHOOD, FALSE, L"NetHood", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Network Shortcuts" },
        { CSIDL_PRINTHOOD, FALSE, L"PrintHood", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Printer Shortcuts" },
        { CSIDL_ADMINTOOLS, FALSE, L"Administrative Tools", L"%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },
        { CSIDL_CDBURN_AREA, FALSE, L"CD Burning", L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\Burn\\Burn" },
        { CSIDL_COMMON_APPDATA, TRUE, L"Common AppData", L"%ProgramData%" },
        { CSIDL_COMMON_DESKTOPDIRECTORY, TRUE, L"Common Desktop", L"%PUBLIC%\\Desktop" },
        { CSIDL_COMMON_DOCUMENTS, TRUE, L"Common Documents", L"%PUBLIC%\\Documents" },
        { CSIDL_COMMON_STARTMENU, TRUE, L"Common Start Menu", L"%ProgramData%\\Microsoft\\Windows\\Start Menu" },
        { CSIDL_COMMON_PROGRAMS, TRUE, L"Common Programs", L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs" },
        { CSIDL_COMMON_STARTUP, TRUE, L"Common Startup", L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
        { CSIDL_COMMON_TEMPLATES, TRUE, L"Common Templates", L"%ProgramData%\\Microsoft\\Windows\\Templates" },
        { CSIDL_COMMON_ADMINTOOLS, TRUE, L"Common Administrative Tools", L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },
        { CSIDL_COMMON_MUSIC, TRUE, L"CommonMusic", L"%PUBLIC%\\Music" },
        { CSIDL_COMMON_PICTURES, TRUE, L"CommonPictures", L"%PUBLIC%\\Pictures" },
        { CSIDL_COMMON_VIDEO, TRUE, L"CommonVideo", L"%PUBLIC%\\Videos" },
    };
    WCHAR raw[MAX_PATH], val[MAX_PATH], path[MAX_PATH], exp[MAX_PATH];
    DWORD type;
    for (size_t i = 0; i < sizeof folders / sizeof *folders; i++) {
        HKEY root = folders[i].common ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        BOOL ok = get_value(root, USF, folders[i].name, &type, raw, MAX_PATH);
        if (!ok || type != REG_EXPAND_SZ || wcscmp(raw, folders[i].raw)) { printf("  User Shell Folders %ls: %d type %lu '%ls'\n", folders[i].name, ok, type, ok ? raw : L""); fails++; continue; }
        ok = get_value(root, SF, folders[i].name, &type, val, MAX_PATH);
        HRESULT hr = SHGetFolderPathW(NULL, folders[i].csidl, NULL, SHGFP_TYPE_CURRENT, path);
        ExpandEnvironmentStringsW(raw, exp, MAX_PATH);
        if (!ok || type != REG_SZ || hr != S_OK || wcscmp(val, path) || wcscmp(val, exp)) {
            printf("  Shell Folders %ls: %d type %lu '%ls', SHGetFolderPath %#lx '%ls', expanded '%ls'\n", folders[i].name, ok, type, ok ? val : L"", hr, path, exp);
            fails++;
        }
    }
    /* the profile variable the common folders use */
    CHECK(GetEnvironmentVariableW(L"PUBLIC", val, MAX_PATH) && !wcscmp(val, L"C:\\users\\Public"));
    /* the marker a fresh profile has, only in HKCU */
    CHECK(get_value(HKEY_CURRENT_USER, SF, L"!Do not use this registry key", &type, val, MAX_PATH) && type == REG_SZ &&
          !wcscmp(val, L"Use the SHGetFolderPath or SHGetKnownFolderPath function instead"));
    /* known folders without a CSIDL, by their GUID names */
    static const struct { const GUID *id; const WCHAR *name, *sub; } kf[] = {
        { &FOLDERID_Downloads, L"{374DE290-123F-4565-9164-39C4925E467B}", L"\\Downloads" },
        { &FOLDERID_SavedGames, L"{4C5C32FF-BB9D-43b0-B5B4-2D72E54EAAA4}", L"\\Saved Games" },
    };
    WCHAR profile[MAX_PATH];
    GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
    for (size_t i = 0; i < sizeof kf / sizeof *kf; i++) {
        WCHAR *p = NULL, want[MAX_PATH];
        swprintf(want, MAX_PATH, L"%ls%ls", profile, kf[i].sub);
        CHECK(get_value(HKEY_CURRENT_USER, SF, kf[i].name, &type, val, MAX_PATH) && type == REG_SZ && !wcscmp(val, want));
        CHECK(SHGetKnownFolderPath(kf[i].id, 0, NULL, &p) == S_OK && p && !wcscmp(p, want));
        CoTaskMemFree(p);
    }
    /* FOLDERID_CommonTemplates is the common folder, not the user's (bug: it returned the user templates) */
    WCHAR *p = NULL;
    CHECK(SHGetKnownFolderPath(&FOLDERID_CommonTemplates, 0, NULL, &p) == S_OK && p && !wcscmp(p, L"C:\\ProgramData\\Microsoft\\Windows\\Templates"));
    CoTaskMemFree(p);
    /* failing cases: a CSIDL Windows does not know, a virtual folder without a path, unknown flags;
     * the buffer is an empty string then */
    path[0] = 'x'; CHECK(SHGetFolderPathW(NULL, 0x7F, NULL, SHGFP_TYPE_CURRENT, path) == E_INVALIDARG && !path[0]);
    path[0] = 'x'; CHECK(SHGetFolderPathW(NULL, CSIDL_DRIVES, NULL, SHGFP_TYPE_CURRENT, path) == E_INVALIDARG && !path[0]);
    path[0] = 'x'; CHECK(SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, 2, path) == E_INVALIDARG && !path[0]);
    char a[MAX_PATH] = "x";
    CHECK(SHGetFolderPathA(NULL, CSIDL_DRIVES, NULL, SHGFP_TYPE_CURRENT, a) == E_INVALIDARG && !a[0]);
    CHECK(SHGetFolderPathA(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_DEFAULT, a) == S_OK && !strcmp(a, "C:\\ProgramData"));
}

/* a folder redirected in User Shell Folders: SHGetFolderPath and SHGetKnownFolderPath follow it,
 * the Shell Folders cache too (in the next process); a value of the wrong type is ignored */
static void test_redirect(const char *exe)
{
    HKEY k;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, USF, 0, KEY_ALL_ACCESS, &k) == ERROR_SUCCESS);
    const WCHAR *redir = L"%USERPROFILE%\\Redirected Music";
    CHECK(RegSetValueExW(k, L"My Music", 0, REG_EXPAND_SZ, (const BYTE *)redir, (DWORD)(wcslen(redir) + 1) * 2) == ERROR_SUCCESS);
    WCHAR want[MAX_PATH], path[MAX_PATH], *p = NULL;
    ExpandEnvironmentStringsW(redir, want, MAX_PATH);
    CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, want));
    CHECK(SHGetKnownFolderPath(&FOLDERID_Music, 0, NULL, &p) == S_OK && p && !wcscmp(p, want));
    CoTaskMemFree(p);
    /* a new process refreshes the cache */
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" verify-cache", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0);
    /* misuse: a DWORD where the path should be is not a path; the default applies */
    DWORD d = 5;
    CHECK(RegSetValueExW(k, L"My Music", 0, REG_DWORD, (const BYTE *)&d, 4) == ERROR_SUCCESS);
    WCHAR profile[MAX_PATH], def[MAX_PATH];
    GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
    swprintf(def, MAX_PATH, L"%ls\\Music", profile);
    CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, def));
    /* restore the default */
    const WCHAR *orig = L"%USERPROFILE%\\Music";
    CHECK(RegSetValueExW(k, L"My Music", 0, REG_EXPAND_SZ, (const BYTE *)orig, (DWORD)(wcslen(orig) + 1) * 2) == ERROR_SUCCESS);
    RegCloseKey(k);
    CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, def));
}

static int verify_cache(void)
{
    WCHAR val[MAX_PATH], want[MAX_PATH];
    DWORD type;
    ExpandEnvironmentStringsW(L"%USERPROFILE%\\Redirected Music", want, MAX_PATH);
    if (!get_value(HKEY_CURRENT_USER, SF, L"My Music", &type, val, MAX_PATH) || type != REG_SZ || wcscmp(val, want)) {
        printf("FAIL cache: '%ls' want '%ls'\n", val, want);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "verify-cache")) return verify_cache();
    CoInitialize(NULL);
    test_shell_folders();
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    test_redirect(exe);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("SHELLDEFAULTS OK\n");
    return 0;
}
