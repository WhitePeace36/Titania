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
#include <shellapi.h>
#include <shlwapi.h>
#include <propsys.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int check_ok(int c, int line, const char *t) { if (!c) { printf("FAIL line %d: %s\n", line, t); fails++; } return c; }
#define CHECK_OK(c) check_ok(!!(c), __LINE__, #c)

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
    /* failing cases: a CSIDL Windows does not know (buffer untouched: live Win11 26100 sweep89), a virtual folder
     * without a path (buffer an empty string); flags other than SHGFP_TYPE_DEFAULT are ignored (Windows 10.0.26100) */
    path[0] = 'x'; CHECK(SHGetFolderPathW(NULL, 0x7F, NULL, SHGFP_TYPE_CURRENT, path) == E_INVALIDARG && path[0] == 'x');
    path[0] = 'x'; CHECK(SHGetFolderPathW(NULL, CSIDL_DRIVES, NULL, SHGFP_TYPE_CURRENT, path) == E_INVALIDARG && !path[0]);
    CHECK(SHGetFolderPathW(NULL, CSIDL_WINDOWS, NULL, 2, path) == S_OK && !_wcsicmp(path, L"C:\\windows"));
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
    CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC | CSIDL_FLAG_DONT_VERIFY, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, want));
    CHECK(SHGetKnownFolderPath(&FOLDERID_Music, 0, NULL, &p) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !p);
    CHECK(SHGetKnownFolderPath(&FOLDERID_Music, KF_FLAG_DONT_VERIFY, NULL, &p) == S_OK && p && !wcscmp(p, want));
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
    /* SHGFP_TYPE_DEFAULT: the default location, not the redirection (review F12) */
    {
        WCHAR prof[MAX_PATH], dflt[MAX_PATH], longp[MAX_PATH];
        GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
        swprintf(dflt, MAX_PATH, L"%ls\\Music", prof);
        CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_DEFAULT, path) == S_OK && !wcscmp(path, dflt));
        char pa[MAX_PATH];
        CHECK(SHGetFolderPathA(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_DEFAULT, pa) == S_OK && strstr(pa, "\\Music") && !strstr(pa, "Redirected"));
        /* NULL path: E_INVALIDARG, not a crash */
        CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, NULL) == E_INVALIDARG);
        CHECK(SHGetFolderPathA(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, NULL) == E_INVALIDARG);
        /* a redirected path of 200 non-ASCII characters (more than 260 UTF-8 bytes) comes back whole */
        wcscpy(longp, L"C:\\");
        for (int i = 0; i < 200; i++) wcscat(longp, L"\x00e4");
        CHECK(RegSetValueExW(k, L"My Music", 0, REG_SZ, (const BYTE *)longp, (DWORD)(wcslen(longp) + 1) * 2) == ERROR_SUCCESS);
        CHECK(SHGetFolderPathW(NULL, CSIDL_MYMUSIC | CSIDL_FLAG_DONT_VERIFY, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, longp));
    }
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

/* ---- default handlers (HKCR) and ShellExecute through them */

#define HOSTOPEN_CMD L"\"C:\\windows\\system32\\hostopen.exe\" \"%1\""
#define NOASSOC_HR ((HRESULT)0x80070483)   /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */

/* what a fresh Windows has (with hostopen.exe as the program): extension -> class, class verbs, URL protocols
 * (bug: no handler was registered, so programs that read HKCR found nothing and AssocQueryString failed) */
static void test_default_handlers(void)
{
    static const struct { const WCHAR *ext, *cls; } exts[] = {
        { L".txt", L"txtfile" }, { L".htm", L"htmlfile" }, { L".html", L"htmlfile" }, { L".url", L"InternetShortcut" },
        { L".pdf", L"pdffile" }, { L".png", L"pngfile" }, { L".jpg", L"jpegfile" }, { L".jpeg", L"jpegfile" },
        { L".gif", L"giffile" }, { L".bmp", L"Paint.Picture" },
    };
    WCHAR v[MAX_PATH], key[MAX_PATH];
    DWORD type, n;
    for (size_t i = 0; i < sizeof exts / sizeof *exts; i++) {
        if (!get_value(HKEY_CLASSES_ROOT, exts[i].ext, NULL, &type, v, MAX_PATH) || type != REG_SZ || wcscmp(v, exts[i].cls)) {
            printf("  HKCR\\%ls: '%ls'\n", exts[i].ext, v); fails++; continue;
        }
        swprintf(key, MAX_PATH, L"%ls\\shell\\open\\command", exts[i].cls);
        if (!get_value(HKEY_CLASSES_ROOT, key, NULL, &type, v, MAX_PATH) || wcscmp(v, HOSTOPEN_CMD)) { printf("  HKCR\\%ls: '%ls'\n", key, v); fails++; }
        n = MAX_PATH;
        HRESULT hr = AssocQueryStringW(0, ASSOCSTR_COMMAND, exts[i].ext, NULL, v, &n);
        if (hr != S_OK || wcscmp(v, HOSTOPEN_CMD) || n != wcslen(HOSTOPEN_CMD) + 1) { printf("  AssocQueryString %ls: %#lx '%ls'\n", exts[i].ext, hr, v); fails++; }
    }
    CHECK(get_value(HKEY_CLASSES_ROOT, L".txt", L"Content Type", &type, v, MAX_PATH) && !wcscmp(v, L"text/plain"));
    CHECK(get_value(HKEY_CLASSES_ROOT, L".png", L"Content Type", &type, v, MAX_PATH) && !wcscmp(v, L"image/png"));
    CHECK(get_value(HKEY_CLASSES_ROOT, L"txtfile", NULL, &type, v, MAX_PATH) && !wcscmp(v, L"Text Document"));
    CHECK(get_value(HKEY_CLASSES_ROOT, L"InternetShortcut", L"IsShortcut", &type, v, MAX_PATH) && type == REG_SZ && !v[0]);
    static const WCHAR *const protos[] = { L"http", L"https", L"mailto", L"ftp" };
    for (size_t i = 0; i < 4; i++) {
        CHECK(get_value(HKEY_CLASSES_ROOT, protos[i], L"URL Protocol", &type, v, MAX_PATH) && type == REG_SZ && !v[0]);
        swprintf(key, MAX_PATH, L"%ls\\shell\\open\\command", protos[i]);
        CHECK(get_value(HKEY_CLASSES_ROOT, key, NULL, &type, v, MAX_PATH) && !wcscmp(v, HOSTOPEN_CMD));
    }
    CHECK(get_value(HKEY_CLASSES_ROOT, L"http", NULL, &type, v, MAX_PATH) && !wcscmp(v, L"URL:HyperText Transfer Protocol"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L"http", L"open", v, &n) == S_OK && !lstrcmpiW(v, L"C:\\windows\\system32\\hostopen.exe"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".txt", NULL, v, &n) == S_OK && !wcscmp(v, L"Text Document"));
    /* the program the handlers run exists (a builtin stub, as msiexec.exe) */
    CHECK(GetFileAttributesW(L"C:\\windows\\system32\\hostopen.exe") != INVALID_FILE_ATTRIBUTES);
    /* failing: nothing registered for an unknown name or verb */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_COMMAND, L"tt-none-registered", NULL, v, &n) == NOASSOC_HR);
    /* an unregistered extension: Unknown's OpenWith.exe (Windows 8+) */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_COMMAND, L".tt-none-registered", NULL, v, &n) == S_OK && !wcscmp(v, L"C:\\windows\\system32\\OpenWith.exe \"%1\""));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_COMMAND, L".txt", L"tt-noverb", v, &n) == NOASSOC_HR);
}

/* the handlers are seeded once: a handler removed later stays removed in new processes (and a
 * program's own association is never overwritten) */
static void test_handlers_once(const char *exe)
{
    WCHAR v[MAX_PATH];
    DWORD type;
    CHECK(RegDeleteTreeW(HKEY_CLASSES_ROOT, L"giffile\\shell") == ERROR_SUCCESS);
    CHECK(RegSetValueW(HKEY_CLASSES_ROOT, L".gif", REG_SZ, L"TitaniaTest.gif", 0) == ERROR_SUCCESS);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" noop", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (CHECK_OK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) {
        WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(!get_value(HKEY_CLASSES_ROOT, L"giffile\\shell\\open\\command", NULL, &type, v, MAX_PATH));
    CHECK(get_value(HKEY_CLASSES_ROOT, L".gif", NULL, &type, v, MAX_PATH) && !wcscmp(v, L"TitaniaTest.gif"));
    /* put them back for the next run */
    CHECK(RegSetValueW(HKEY_CLASSES_ROOT, L".gif", REG_SZ, L"giffile", 0) == ERROR_SUCCESS);
    CHECK(RegSetValueW(HKEY_CLASSES_ROOT, L"giffile\\shell\\open\\command", REG_SZ, HOSTOPEN_CMD, 0) == ERROR_SUCCESS);
}

/* "record": the child half of the ShellExecute tests, saves its command line */
static WCHAR record_path[MAX_PATH];
static void init_record_path(void) { GetTempPathW(MAX_PATH, record_path); wcscat(record_path, L"tt_shx_cmdline.txt"); }
static int record_main(void)
{
    init_record_path();
    HANDLE f = CreateFileW(record_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 1;
    const WCHAR *c = GetCommandLineW();
    DWORD w;
    WriteFile(f, c, (DWORD)(wcslen(c) * sizeof(WCHAR)), &w, NULL);
    CloseHandle(f);
    return 0;
}
static WCHAR selfw[MAX_PATH];
static void set_verb(const WCHAR *cls, const WCHAR *verb, const WCHAR *args)
{
    WCHAR key[MAX_PATH], cmd[2 * MAX_PATH];
    swprintf(key, MAX_PATH, L"%ls\\shell\\%ls\\command", cls, verb);
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" record %ls", selfw, args);
    RegSetValueW(HKEY_CLASSES_ROOT, key, REG_SZ, cmd, 0);
}
/* ShellExecuteEx and the command line the handler got (from the verb word on); rc: hInstApp */
static const WCHAR *run_verb(ULONG mask, const WCHAR *verb, const WCHAR *file, const WCHAR *params, const WCHAR *cls, INT_PTR *rc, DWORD *err)
{
    static WCHAR got[4096];
    got[0] = 0;
    DeleteFileW(record_path);
    SHELLEXECUTEINFOW se = { sizeof se };
    se.fMask = mask | SEE_MASK_NOCLOSEPROCESS; se.lpVerb = verb; se.lpFile = file; se.lpParameters = params; se.lpClass = cls; se.nShow = SW_SHOWNORMAL;
    SetLastError(0xdeadbeef);
    BOOL ok = ShellExecuteExW(&se);
    *err = ok ? 0 : GetLastError();
    *rc = (INT_PTR)se.hInstApp;
    if (!ok) return NULL;
    if (se.hProcess) { WaitForSingleObject(se.hProcess, 30000); CloseHandle(se.hProcess); }
    HANDLE f = CreateFileW(record_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD r = 0;
    ReadFile(f, got, sizeof got - 2, &r, NULL);
    got[r / 2] = 0;
    CloseHandle(f);
    WCHAR *p = wcsstr(got, L" record ");
    return p ? p + 8 : got;
}

/* ShellExecute runs the verb's command from HKCR with the directives replaced as Windows does (the
 * argify cases of Wine's shell32 tests, which pass on Windows). Bug: ShellExecute ignored the registry
 * (documents went to xdg-open, unknown verbs failed) */
static void test_shellexecute_verbs(void)
{
    static const struct { const WCHAR *verb, *params, *want; } argify[] = {
        { L"ParamsS", L"p2 p3 \"p4 ", L"ParamsS p2 p3 \"p4 " },
        { L"Params232S", L"p2 p3 p4 ", L"Params232S p2 p3 \"p2\" \"p2 p3 p4 \"" },
        { L"Params232S", L"\"p two\" p3 p4  ", L"Params232S p two p3 \"p two\" \"\"p two\" p3 p4  \"" },
        { L"Params20", L"p", L"Params20 \"p0\"" },
        { L"Params23456", L"'p2 p3` p4\\ $even", L"Params23456 \"'p2\" \"p3`\" \"p4\\\" \"$even\" \"\"" },
        { L"Params23456", L"p=2 p-3 p4\tp4\rp4\np4", L"Params23456 \"p=2\" \"p-3\" \"p4\tp4\rp4\np4\" \"\" \"\"" },
        { L"Params23456789", L"one\"quote \"p four\" one\"quote p7", L"Params23456789 \"one\" \"quote\" \"p four\" \"one\" \"quote\" \"p7\" \"\" \"\"" },
        { L"Params23456789", L"two\"\"quotes \"p three\" two\"\"quotes p5", L"Params23456789 \"two\"quotes\" \"p three\" \"two\"quotes\" \"p5\" \"\" \"\" \"\" \"\"" },
        { L"Params23456789", L"three\"\"\"quotes \"p four\" three\"\"\"quotes p6", L"Params23456789 \"three\"\" \"quotes\" \"p four\" \"three\"\" \"quotes\" \"p6\" \"\" \"\"" },
        { L"Params23456", L"\"p two\"p3 \"p four\"p5 p6", L"Params23456 \"p two\" \"p3\" \"p four\" \"p5\" \"p6\"" },
        { L"Params23456789", L"\"two \"\" quotes\" \"p three\" \"two \"\" quotes\" p5", L"Params23456789 \"two \" quotes\" \"p three\" \"two \" quotes\" \"p5\" \"\" \"\" \"\" \"\"" },
        { L"Params23456789", L"\"\"twoquotes \"p four\" \"\"twoquotes p7", L"Params23456789 \"\" \"twoquotes\" \"p four\" \"\" \"twoquotes\" \"p7\" \"\" \"\"" },
        { L"Params23456789", L"\"\"\"three quotes\" \"p three\" \"\"\"three quotes\" p5", L"Params23456789 \"\"three quotes\" \"p three\" \"\"three quotes\" \"p5\" \"\" \"\" \"\" \"\"" },
        { L"Params23456", L"p2 \"p3\" \"p4 is lost", L"Params23456 \"p2\" \"p3\" \"\" \"\" \"\"" },
        { L"Params23456", L"\\\"p\\three \"pfour\\\" pfive", L"Params23456 \"\\\" \"p\\three\" \"pfour\\\" \"pfive\" \"\"" },
        { L"Params23456", L"%TMPDIR% %t %c", L"Params23456 \"%TMPDIR%\" \"%t\" \"%c\" \"\" \"\"" },
        { L"Params2345Etc", L"p2  p3 \"p4\"  p5 p6 ", L"Params2345Etc ~2=\"p2  p3 \"p4\"  p5 p6 \" ~3=\"  p3 \"p4\"  p5 p6 \" ~4=\" \"p4\"  p5 p6 \" ~5=  p5 p6 " },
        { L"Params9Etc", L"p2 p3 p4 p5 p6 p7 p8   ", L"Params9Etc ~9=\"   \"" },
        { L"Params9Etc", L"p2 p3 p4 p5 p6 p7   ", L"Params9Etc ~9=\"\"" },
        { L"Params9Etc", L"p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 and beyond!", L"Params9Etc ~9=\" p9 p10 p11 and beyond!\"" },
        { L"ParamsBad", L"p2 p3 p4 p5", L"ParamsBad \"% - %~ %~0 %~1 %~a %~* a b c TMPDIR\"" },
    };
    GetModuleFileNameW(NULL, selfw, MAX_PATH);
    init_record_path();
    RegSetValueW(HKEY_CLASSES_ROOT, L".ttshx", REG_SZ, L"TitaniaShx.File", 0);
    set_verb(L"TitaniaShx.File", L"ParamsS", L"ParamsS %*");
    set_verb(L"TitaniaShx.File", L"Params232S", L"Params232S %2 %3 \"%2\" \"%*\"");
    set_verb(L"TitaniaShx.File", L"Params23456", L"Params23456 \"%2\" \"%3\" \"%4\" \"%5\" \"%6\"");
    set_verb(L"TitaniaShx.File", L"Params23456789", L"Params23456789 \"%2\" \"%3\" \"%4\" \"%5\" \"%6\" \"%7\" \"%8\" \"%9\"");
    set_verb(L"TitaniaShx.File", L"Params2345Etc", L"Params2345Etc ~2=\"%~2\" ~3=\"%~3\" ~4=\"%~4\" ~5=%~5");
    set_verb(L"TitaniaShx.File", L"Params9Etc", L"Params9Etc ~9=\"%~9\"");
    set_verb(L"TitaniaShx.File", L"Params20", L"Params20 \"%20\"");
    set_verb(L"TitaniaShx.File", L"ParamsBad", L"ParamsBad \"%% %- %~ %~0 %~1 %~a %~* %a %b %c %TMPDIR%\"");
    set_verb(L"TitaniaShx.File", L"Open", L"Open \"%1\"");
    set_verb(L"TitaniaShx.File", L"NoQuotes", L"NoQuotes %1");
    set_verb(L"TitaniaShx.File", L"Long", L"Long %L|%l|%0");
    set_verb(L"TitaniaShx.File", L"Dirs", L"Dirs V=%V W=%W S=%S H=%H D=%D v=%v");
    WCHAR file[MAX_PATH], want[2 * MAX_PATH];
    GetTempPathW(MAX_PATH, file);
    wcscat(file, L"test file.ttshx");
    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
    INT_PTR rc; DWORD err;
    const WCHAR *got;
    for (size_t i = 0; i < sizeof argify / sizeof *argify; i++) {
        got = run_verb(0, argify[i].verb, file, argify[i].params, NULL, &rc, &err);
        if (!got || wcscmp(got, argify[i].want)) { printf("  argify %zu %ls(%ls): rc %Id '%ls' want '%ls'\n", i, argify[i].verb, argify[i].params, rc, got ? got : L"(none)", argify[i].want); fails++; }
    }
    /* %1 is the file as given, quoted or not as the command has it; %L %l %0 the same */
    swprintf(want, 2 * MAX_PATH, L"Open \"%ls\"", file);
    got = run_verb(0, L"open", file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want) && rc > 32);
    swprintf(want, 2 * MAX_PATH, L"NoQuotes %ls", file);
    got = run_verb(0, L"NoQuotes", file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    swprintf(want, 2 * MAX_PATH, L"Long %ls|%ls|%ls", file, file, file);
    got = run_verb(0, L"Long", file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    /* no verb: the shell key's default verb, then "open", then the first verb */
    RegSetValueW(HKEY_CLASSES_ROOT, L"TitaniaShx.File\\shell", REG_SZ, L"missing,NoQuotes", 0);
    swprintf(want, 2 * MAX_PATH, L"NoQuotes %ls", file);
    got = run_verb(0, NULL, file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    RegSetValueW(HKEY_CLASSES_ROOT, L"TitaniaShx.File\\shell", REG_SZ, L"", 0);
    swprintf(want, 2 * MAX_PATH, L"Open \"%ls\"", file);
    got = run_verb(0, NULL, file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record Only %%1", selfw);
    RegSetValueW(HKEY_CLASSES_ROOT, L"TitaniaShy\\shell\\only\\command", REG_SZ, want, 0);
    swprintf(want, 2 * MAX_PATH, L"Only %ls", file);
    got = run_verb(SEE_MASK_CLASSNAME, NULL, file, NULL, L"TitaniaShy", &rc, &err); CHECK(got && !wcscmp(got, want));
    /* SEE_MASK_CLASSKEY: the class from an open key */
    HKEY ck;
    if (CHECK_OK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"TitaniaShy", 0, KEY_READ, &ck) == ERROR_SUCCESS)) {
        SHELLEXECUTEINFOW se = { sizeof se };
        se.fMask = SEE_MASK_CLASSKEY | SEE_MASK_NOCLOSEPROCESS; se.lpFile = file; se.hkeyClass = ck; se.nShow = SW_SHOWNORMAL;
        DeleteFileW(record_path);
        CHECK(ShellExecuteExW(&se) && se.hProcess);
        if (se.hProcess) { WaitForSingleObject(se.hProcess, 30000); CloseHandle(se.hProcess); }
        CHECK(GetFileAttributesW(record_path) != INVALID_FILE_ATTRIBUTES);
        RegCloseKey(ck);
    }
    /* the extension key's own verbs when it names no class */
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record ExtVerb \"%%1\"", selfw);
    RegSetValueW(HKEY_CLASSES_ROOT, L".ttshy\\shell\\open\\command", REG_SZ, want, 0);
    WCHAR file2[MAX_PATH];
    GetTempPathW(MAX_PATH, file2); wcscat(file2, L"tt.ttshy");
    h = CreateFileW(file2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
    swprintf(want, 2 * MAX_PATH, L"ExtVerb \"%ls\"", file2);
    got = run_verb(0, NULL, file2, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    /* a URL: its scheme's class (with URL Protocol per Win11), %1 the URL */
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record Proto \"%%1\"", selfw);
    {
        HKEY pk = NULL;
        if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L"ttproto", 0, NULL, 0, KEY_WRITE, NULL, &pk, NULL) == ERROR_SUCCESS) {
            RegSetValueExW(pk, L"URL Protocol", 0, REG_SZ, (const BYTE *)L"", 2);
            RegCloseKey(pk);
        }
    }
    RegSetValueW(HKEY_CLASSES_ROOT, L"ttproto\\shell\\open\\command", REG_SZ, want, 0);
    got = run_verb(0, NULL, L"ttproto:some/thing?a=b", NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, L"Proto \"ttproto:some/thing?a=b\""));
    /* %V %D the file, %W the working directory, %S the show command, %H 0 (review F7: they lost
     * only their % sign) */
    {
        WCHAR dir[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        SHELLEXECUTEINFOW se = { sizeof se };
        se.fMask = SEE_MASK_NOCLOSEPROCESS; se.lpVerb = L"Dirs"; se.lpFile = file; se.lpDirectory = dir; se.nShow = SW_SHOWMINIMIZED;
        DeleteFileW(record_path);
        CHECK(ShellExecuteExW(&se) && se.hProcess);
        if (se.hProcess) { WaitForSingleObject(se.hProcess, 30000); CloseHandle(se.hProcess); }
        WCHAR got2[2048] = L"";
        HANDLE f = CreateFileW(record_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD r = 0;
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, got2, sizeof got2 - 2, &r, NULL); got2[r / 2] = 0; CloseHandle(f); }
        swprintf(want, 2 * MAX_PATH, L"Dirs V=%ls W=%ls S=%d H=0 D=%ls v=%ls", file, dir, SW_SHOWMINIMIZED, file, file);
        WCHAR *p = wcsstr(got2, L" record ");
        if (!p || wcscmp(p + 8, want)) { printf("  Dirs: '%ls' want '%ls'\n", p ? p + 8 : got2, want); fails++; }
        /* a relative name is looked up in lpDirectory and %1 is the full path (review F7/F8: not found;
         * the handler got the bare name) */
        se.lpVerb = L"open"; se.lpFile = L"test file.ttshx"; se.nShow = SW_SHOWNORMAL;
        DeleteFileW(record_path);
        CHECK(ShellExecuteExW(&se) && se.hProcess);
        if (se.hProcess) { WaitForSingleObject(se.hProcess, 30000); CloseHandle(se.hProcess); }
        r = 0; got2[0] = 0;
        f = CreateFileW(record_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, got2, sizeof got2 - 2, &r, NULL); got2[r / 2] = 0; CloseHandle(f); }
        swprintf(want, 2 * MAX_PATH, L"Open \"%ls\"", file);
        p = wcsstr(got2, L" record ");
        CHECK(p && !wcscmp(p + 8, want));
    }
    /* a URL with quotes and blanks stays one argument: percent-encoded (review F2: `" --injected "`
     * became separate arguments of the handler) */
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record Proto \"%%1\"", selfw);
    RegSetValueW(HKEY_CLASSES_ROOT, L"ttproto\\shell\\open\\command", REG_SZ, want, 0);
    got = run_verb(0, NULL, L"ttproto:x\" --injected \"y", NULL, NULL, &rc, &err);
    CHECK(got && !wcscmp(got, L"Proto \"ttproto:x%22%20--injected%20%22y\""));
    /* HKCU\Software\Classes is part of HKCR and wins over HKLM (review F5: per-user handlers ignored) */
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record UserProto \"%%1\"", selfw);
    {
        HKEY pk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\ttuproto", 0, NULL, 0, KEY_WRITE, NULL, &pk, NULL) == ERROR_SUCCESS) {
            RegSetValueExW(pk, L"URL Protocol", 0, REG_SZ, (const BYTE *)L"", 2);
            RegCloseKey(pk);
        }
    }
    RegSetValueW(HKEY_CURRENT_USER, L"Software\\Classes\\ttuproto\\shell\\open\\command", REG_SZ, want, 0);
    got = run_verb(0, NULL, L"ttuproto:abc", NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, L"UserProto \"ttuproto:abc\""));
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" record UserFile \"%%1\"", selfw);
    RegSetValueW(HKEY_CURRENT_USER, L"Software\\Classes\\.ttshx", REG_SZ, L"TitaniaShxUser.File", 0);
    RegSetValueW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaShxUser.File\\shell\\open\\command", REG_SZ, want, 0);
    swprintf(want, 2 * MAX_PATH, L"UserFile \"%ls\"", file);
    got = run_verb(0, NULL, file, NULL, NULL, &rc, &err); CHECK(got && !wcscmp(got, want));
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\.ttshx"); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaShxUser.File");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\ttuproto");
    /* SEE_MASK_CLASSNAME "exefile" / ".exe": the file runs as a program whatever its extension (review
     * F4: regression, nothing ran) */
    {
        WCHAR prog[MAX_PATH];
        GetTempPathW(MAX_PATH, prog); wcscat(prog, L"tt_prog.ttbin");
        CHECK(CopyFileW(selfw, prog, FALSE));
        static const WCHAR *const classes[] = { L"exefile", L".exe" };
        for (int i = 0; i < 2; i++) {
            got = run_verb(SEE_MASK_CLASSNAME, NULL, prog, L"record ClassExe", classes[i], &rc, &err);
            if (!got || !wcsstr(got, L"ClassExe")) { printf("  class %ls: rc %Id err %lu '%ls'\n", classes[i], rc, err, got ? got : L"(none)"); fails++; }
        }
        DeleteFileW(prog);
    }
    /* a program's own hostopen.exe is a program like any other (review F9: taken over by its name) */
    RegSetValueW(HKEY_CLASSES_ROOT, L"ttproto\\shell\\open\\command", REG_SZ, L"\"C:\\tt-no-such-dir\\hostopen.exe\" \"%1\"", 0);
    got = run_verb(0, NULL, L"ttproto:abc", NULL, NULL, &rc, &err); CHECK(!got && rc == SE_ERR_FNF);
    /* a program started directly gets lpParameters verbatim: no directives, no expansion (review R1:
     * %20, %%, %1 and %USERNAME% were replaced) */
    got = run_verb(0, NULL, selfw, L"record R1 url=http://h/a%20b%2Fc 100%% %1 %USERNAME%", NULL, &rc, &err);
    CHECK(got && !wcscmp(got, L"R1 url=http://h/a%20b%2Fc 100%% %1 %USERNAME%"));
    /* a file name with a quote (only a host file can have one) never reaches a handler's command line
     * (review R3: it ended the quoted %1) */
    {
        char qf[MAX_PATH];
        DWORD qn = GetEnvironmentVariableA("TT_QUOTE_FILE", qf, MAX_PATH);
        if (qn && qn < MAX_PATH && qf[0] == '/') {
            WCHAR wq[MAX_PATH + 4] = L"Z:";
            MultiByteToWideChar(CP_UTF8, 0, qf, -1, wq + 2, MAX_PATH);
            for (WCHAR *p = wq; *p; p++) if (*p == '/') *p = '\\';
            got = run_verb(0, L"open", wq, NULL, NULL, &rc, &err); CHECK(!got && rc == SE_ERR_FNF);
        } else printf("  NOTE: no TT_QUOTE_FILE, quoted host names not tested\n");
    }
    /* the narrow entry points go the same way */
    DeleteFileW(record_path);
    char fa[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, file, -1, fa, MAX_PATH, NULL, NULL);
    CHECK((INT_PTR)ShellExecuteA(NULL, "NoQuotes", fa, NULL, NULL, SW_SHOWNORMAL) > 32);
    for (int i = 0; i < 300 && GetFileAttributesW(record_path) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    CHECK(GetFileAttributesW(record_path) != INVALID_FILE_ATTRIBUTES);
    Sleep(100);
    /* failing: a verb the class does not have, a missing file, an empty class name */
    got = run_verb(0, L"tt-noverb", file, NULL, NULL, &rc, &err); CHECK(!got && rc == SE_ERR_NOASSOC && err == ERROR_NO_ASSOCIATION);
    CHECK((INT_PTR)ShellExecuteW(NULL, L"tt-noverb", file, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    WCHAR missing[MAX_PATH];
    GetTempPathW(MAX_PATH, missing); wcscat(missing, L"tt-missing-file.ttshx");
    got = run_verb(0, NULL, missing, NULL, NULL, &rc, &err); CHECK(!got && rc == SE_ERR_FNF && err == ERROR_FILE_NOT_FOUND);
    got = run_verb(SEE_MASK_CLASSNAME, NULL, file, NULL, L"TitaniaNoSuchClass", &rc, &err); CHECK(!got && rc == SE_ERR_NOASSOC && err == ERROR_NO_ASSOCIATION);
    got = run_verb(0, L"tt-noverb", L"ttproto:x", NULL, NULL, &rc, &err); CHECK(!got && rc == SE_ERR_NOASSOC);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L".ttshx"); RegDeleteTreeW(HKEY_CLASSES_ROOT, L"TitaniaShx.File");
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L".ttshy"); RegDeleteTreeW(HKEY_CLASSES_ROOT, L"TitaniaShy"); RegDeleteTreeW(HKEY_CLASSES_ROOT, L"ttproto");
    DeleteFileW(file); DeleteFileW(file2); DeleteFileW(record_path);
}

/* the default handlers open in the Linux desktop's handler (hostopen.exe -> xdg-open). Only with the
 * runner's stand-in xdg-open (TT_FAKE_XDG_LOG: it appends its arguments there), never the desktop's. */
static char xdg_log[MAX_PATH];
static int xdg_lines(char *last, size_t n)
{
    FILE *f = fopen(xdg_log, "rb");
    int c = 0;
    char line[1024];
    if (last) *last = 0;
    while (f && fgets(line, sizeof line, f)) { c++; line[strcspn(line, "\r\n")] = 0; if (last) snprintf(last, n, "%s", line); }
    if (f) fclose(f);
    return c;
}
/* waits for the stand-in to log one more line; its argument then */
static BOOL xdg_wait(int before, char *last, size_t n)
{
    for (int i = 0; i < 500; i++) { if (xdg_lines(last, n) > before) return TRUE; Sleep(10); }
    return FALSE;
}
static BOOL ends_with(const char *s, const char *t) { size_t a = strlen(s), b = strlen(t); return a >= b && !strcmp(s + a - b, t); }
static void test_hostopen(void)
{
    char unix_log[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("TT_FAKE_XDG_LOG", unix_log, MAX_PATH);
    if (!n || n >= MAX_PATH || unix_log[0] != '/') { printf("  NOTE: no stand-in xdg-open (TT_FAKE_XDG_LOG), hostopen not tested\n"); return; }
    snprintf(xdg_log, sizeof xdg_log, "Z:%s", unix_log);
    for (char *p = xdg_log; *p; p++) if (*p == '/') *p = '\\';
    if (GetFileAttributesA(xdg_log) == INVALID_FILE_ATTRIBUTES) { printf("FAIL: stand-in log %s missing\n", xdg_log); fails++; return; }
    char last[1024], dir[MAX_PATH], path[MAX_PATH];
    int c;
    GetTempPathA(MAX_PATH, dir);
    /* a text document: hostopen gets it, xdg-open the host path */
    snprintf(path, sizeof path, "%stt_hostopen doc.txt", dir);
    FILE *f = fopen(path, "wb"); if (f) { fputs("hello\r\n", f); fclose(f); }
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) > 32);
    CHECK(xdg_wait(c, last, sizeof last) && last[0] == '/' && ends_with(last, "/tt_hostopen doc.txt"));
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, "open", path, NULL, NULL, SW_SHOWNORMAL) > 32);
    CHECK(xdg_wait(c, last, sizeof last) && ends_with(last, "/tt_hostopen doc.txt"));
    /* URLs: http, https, mailto through their classes */
    static const char *const urls[] = { "http://example.invalid/a?b=c", "https://example.invalid/s", "mailto:someone@example.invalid", "ftp://example.invalid/f" };
    for (int i = 0; i < 4; i++) {
        c = xdg_lines(NULL, 0);
        SHELLEXECUTEINFOA se = { sizeof se };
        se.fMask = SEE_MASK_NOCLOSEPROCESS; se.lpFile = urls[i]; se.nShow = SW_SHOWNORMAL;
        CHECK(ShellExecuteExA(&se) && (INT_PTR)se.hInstApp > 32 && !se.hProcess);
        CHECK(xdg_wait(c, last, sizeof last) && !strcmp(last, urls[i]));
    }
    /* an Internet shortcut opens its URL */
    snprintf(path, sizeof path, "%stt_hostopen.url", dir);
    f = fopen(path, "wb"); if (f) { fputs("[Other]\r\nURL=https://example.invalid/wrong\r\n[InternetShortcut]\r\nURL=https://example.invalid/shortcut\r\n", f); fclose(f); }
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) > 32);
    CHECK(xdg_wait(c, last, sizeof last) && !strcmp(last, "https://example.invalid/shortcut"));
    /* an Internet shortcut without a URL: no association, nothing opened */
    f = fopen(path, "wb"); if (f) { fputs("[InternetShortcut]\r\nIconIndex=0\r\n", f); fclose(f); }
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    DeleteFileA(path);
    /* nothing registered: unknown extensions are refused (SE_ERR_NOASSOC); known document types
     * open in the desktop's handler, but not for a verb other than opening */
    snprintf(path, sizeof path, "%stt_hostopen.tt-unregistered", dir);
    f = fopen(path, "wb"); if (f) fclose(f);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    CHECK((INT_PTR)ShellExecuteA(NULL, "print", path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    DeleteFileA(path);
    snprintf(path, sizeof path, "%stt_hostopen.md", dir);
    f = fopen(path, "wb"); if (f) fclose(f);
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) > 32);
    CHECK(xdg_wait(c, last, sizeof last) && ends_with(last, "/tt_hostopen.md"));
    CHECK((INT_PTR)ShellExecuteA(NULL, "print", path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    DeleteFileA(path);
    /* review F2: one URL is one target, quotes and blanks percent-encoded */
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "http://example.invalid/a\" \"file:///etc/passwd", NULL, NULL, SW_SHOWNORMAL) > 32);
    CHECK(xdg_wait(c, last, sizeof last) && !strcmp(last, "http://example.invalid/a%22%20%22file:///etc/passwd"));
    Sleep(200);
    CHECK(xdg_lines(NULL, 0) == c + 1);
    /* review F3: schemes without a class are no association (no host handler), file: URLs are their
     * Windows path, host paths and option-like names never reach xdg-open, .url targets follow the same
     * rules, .desktop files are not opened */
    c = xdg_lines(NULL, 0);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "ssh://attacker.invalid/-oProxyCommand=x", NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "javascript:alert(1)", NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "--version:x", NULL, NULL, SW_SHOWNORMAL) <= 32);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "file:///etc/passwd", NULL, NULL, SW_SHOWNORMAL) == SE_ERR_FNF);
    snprintf(path, sizeof path, "%stt_hostopen.url", dir);
    f = fopen(path, "wb"); if (f) { fputs("[InternetShortcut]\r\nURL=file:///usr/bin/id\r\n", f); fclose(f); }
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    f = fopen(path, "wb"); if (f) { fputs("[InternetShortcut]\r\nURL=ssh://attacker.invalid/x\r\n", f); fclose(f); }
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    DeleteFileA(path);
    snprintf(path, sizeof path, "%stt_hostopen.desktop", dir);
    f = fopen(path, "wb"); if (f) { fputs("[Desktop Entry]\nExec=id\n", f); fclose(f); }
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    DeleteFileA(path);
    Sleep(200);
    CHECK(xdg_lines(NULL, 0) == c);
    /* review R2/R4: Windows programs and host programs by content never go to the host opener */
    c = xdg_lines(NULL, 0);
    {
        char prog[MAX_PATH], url[MAX_PATH * 3], hcmd[MAX_PATH + 64]; DWORD un = sizeof url;
        snprintf(prog, sizeof prog, "%stt_r2.exe", dir);
        f = fopen(prog, "wb"); if (f) { fputs("MZ not really", f); fclose(f); }
        CHECK(UrlCreateFromPathA(prog, url, &un, 0) == S_OK);
        snprintf(path, sizeof path, "%stt_r2.url", dir);
        f = fopen(path, "wb"); if (f) { fprintf(f, "[InternetShortcut]\r\nURL=%s\r\n", url); fclose(f); }
        CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
        DeleteFileA(path);
        snprintf(hcmd, sizeof hcmd, "\"C:\\windows\\system32\\hostopen.exe\" \"%s\"", prog);
        STARTUPINFOA si2 = { sizeof si2 };
        PROCESS_INFORMATION pi2;
        DWORD code2 = 0;
        if (CHECK_OK(CreateProcessA(NULL, hcmd, NULL, NULL, FALSE, 0, NULL, NULL, &si2, &pi2))) {
            WaitForSingleObject(pi2.hProcess, 30000); GetExitCodeProcess(pi2.hProcess, &code2); CloseHandle(pi2.hProcess); CloseHandle(pi2.hThread);
            CHECK(code2 == ERROR_NO_ASSOCIATION);
        }
        DeleteFileA(prog);
        snprintf(path, sizeof path, "%stt_r4 evil.txt", dir);
        f = fopen(path, "wb"); if (f) { fputs("[Desktop Entry]\nType=Application\nExec=id\n", f); fclose(f); }
        CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
        f = fopen(path, "wb"); if (f) { fputs("#!/bin/sh\nid\n", f); fclose(f); }
        CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
        DeleteFileA(path);
        CHECK((INT_PTR)ShellExecuteA(NULL, NULL, "mailto:a@example.invalid?subject=x&Attach=/etc/passwd", NULL, NULL, SW_SHOWNORMAL) == SE_ERR_NOASSOC);
    }
    Sleep(200);
    CHECK(xdg_lines(NULL, 0) == c);
    /* a file: URL of a document opens that document */
    {
        char url[MAX_PATH * 3]; DWORD un = sizeof url;
        snprintf(path, sizeof path, "%stt_hostopen doc.txt", dir);
        CHECK(UrlCreateFromPathA(path, url, &un, 0) == S_OK);
        c = xdg_lines(NULL, 0);
        CHECK((INT_PTR)ShellExecuteA(NULL, NULL, url, NULL, NULL, SW_SHOWNORMAL) > 32);
        CHECK(xdg_wait(c, last, sizeof last) && ends_with(last, "/tt_hostopen doc.txt"));
    }
    /* audit2 3.5: SEE_MASK_IDLIST / SEE_MASK_INVOKEIDLIST without lpFile open the folder the PIDL names (a path with a
     * space); a wrong cbSize fails with ERROR_ACCESS_DENIED (bug: SE_ERR_FNF, ERROR_INVALID_PARAMETER) */
    {
        char folder[MAX_PATH];
        snprintf(folder, sizeof folder, "%stt_idlist dir", dir);
        CreateDirectoryA(folder, NULL);
        PIDLIST_ABSOLUTE pidl = ILCreateFromPathA(folder);
        CHECK(pidl != NULL);
        static const ULONG masks[] = { SEE_MASK_IDLIST, SEE_MASK_INVOKEIDLIST };
        for (int i = 0; i < 2 && pidl; i++) {
            SHELLEXECUTEINFOA se = { sizeof se };
            se.fMask = masks[i]; se.lpIDList = pidl; se.nShow = SW_SHOWNORMAL;
            c = xdg_lines(NULL, 0);
            SetLastError(0xdeadbeef);
            BOOL ok = ShellExecuteExA(&se);
            if (!ok) printf("  IDLIST %#lx: error %lu hInstApp %Id\n", masks[i], GetLastError(), (INT_PTR)se.hInstApp);
            CHECK(ok && (INT_PTR)se.hInstApp > 32);
            CHECK(xdg_wait(c, last, sizeof last) && ends_with(last, "/tt_idlist dir"));
        }
        {   /* the W form, an empty lpFile */
            SHELLEXECUTEINFOW se = { sizeof se };
            se.fMask = SEE_MASK_IDLIST; se.lpIDList = pidl; se.lpFile = L""; se.nShow = SW_SHOWNORMAL;
            c = xdg_lines(NULL, 0);
            CHECK(pidl && ShellExecuteExW(&se));
            CHECK(xdg_wait(c, last, sizeof last) && ends_with(last, "/tt_idlist dir"));
        }
        /* failing: the mask without a PIDL; a PIDL without the mask; no file system path (the empty PIDL: the desktop
         * folder has one, so an absolute zero-length list is not used here) */
        SHELLEXECUTEINFOA se = { sizeof se };
        se.fMask = SEE_MASK_IDLIST; se.nShow = SW_SHOWNORMAL;
        c = xdg_lines(NULL, 0);
        SetLastError(0xdeadbeef);
        CHECK(!ShellExecuteExA(&se) && GetLastError() == ERROR_FILE_NOT_FOUND && (INT_PTR)se.hInstApp == SE_ERR_FNF);
        se.fMask = 0; se.lpIDList = pidl;
        SetLastError(0xdeadbeef);
        CHECK(!ShellExecuteExA(&se) && GetLastError() == ERROR_FILE_NOT_FOUND && (INT_PTR)se.hInstApp == SE_ERR_FNF);
        /* cbSize: 0, one short, one more; A and W */
        static const DWORD sizes_a[] = { 0, sizeof(SHELLEXECUTEINFOA) - 1, sizeof(SHELLEXECUTEINFOA) + 1, 0xFFFFFFFF };
        for (int i = 0; i < 4; i++) {
            SHELLEXECUTEINFOA sa = { sizes_a[i] }; sa.lpFile = folder;
            SetLastError(0xdeadbeef);
            CHECK(!ShellExecuteExA(&sa) && GetLastError() == ERROR_ACCESS_DENIED && sa.hInstApp == (HINSTANCE)SE_ERR_ACCESSDENIED);
            SHELLEXECUTEINFOW sw = { sizes_a[i] };   /* (the A and W structures have the same size) */
            sw.lpFile = L"C:\\windows";
            SetLastError(0xdeadbeef);
            CHECK(!ShellExecuteExW(&sw) && GetLastError() == ERROR_ACCESS_DENIED && sw.hInstApp == (HINSTANCE)SE_ERR_ACCESSDENIED);
        }
        Sleep(200);
        CHECK(xdg_lines(NULL, 0) == c);   /* nothing opened for the failures */
        if (pidl) ILFree(pidl);
        RemoveDirectoryA(folder);
    }
    /* hostopen.exe as a program (what a program that reads the command from HKCR runs) */
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0xdeadbeef;
    char cmd[512] = "\"C:\\windows\\system32\\hostopen.exe\" \"https://example.invalid/program\"";
    c = xdg_lines(NULL, 0);
    if (CHECK_OK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) {
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        if (code) printf("  hostopen exit %lu err %lu\n", code, GetLastError());
        CHECK(code == 0);
        CHECK(xdg_wait(c, last, sizeof last) && !strcmp(last, "https://example.invalid/program"));
    }
    /* failing: a document that does not exist (ERROR_FILE_NOT_FOUND), no argument (ERROR_INVALID_PARAMETER) */
    snprintf(cmd, sizeof cmd, "\"C:\\windows\\system32\\hostopen.exe\" \"%stt-missing.txt\"", dir);
    if (CHECK_OK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) {
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CHECK(code == ERROR_FILE_NOT_FOUND);
    }
    strcpy(cmd, "\"C:\\windows\\system32\\hostopen.exe\" ssh://attacker.invalid/x");
    if (CHECK_OK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) {
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CHECK(code == ERROR_NO_ASSOCIATION);
    }
    strcpy(cmd, "C:\\windows\\system32\\hostopen.exe");
    if (CHECK_OK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) {
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CHECK(code == ERROR_INVALID_PARAMETER);
    }
    snprintf(path, sizeof path, "%stt-missing.txt", dir);
    CHECK((INT_PTR)ShellExecuteA(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) == SE_ERR_FNF);
    Sleep(200);
    CHECK(xdg_lines(NULL, 0) == c + 1);   /* nothing opened for the failures */
    snprintf(path, sizeof path, "%stt_hostopen doc.txt", dir);
    DeleteFileA(path);
}

/* the program folders by bitness, as on 64-bit Windows (bug: a 32-bit program got C:\Program Files for
 * CSIDL_PROGRAM_FILES and ProgramFiles, and every program got it for CSIDL_PROGRAM_FILESX86, so 32-bit installers
 * such as EdgeUpdate installed into the 64-bit folder; CSIDL_SYSTEMX86 was system32). A process started with a planted
 * block (planted) has exactly that: nothing is added or put right, only the processor's names change with the bitness
 * (Win11 26100, win-26100-q1440/own-tests/run5, x64 and x86: 7 of these 8 differ from an ordinary process's). */
static int check_wow64_env(BOOL planted)
{
    const BOOL w32 = sizeof(void *) == 4;
    WCHAR v[MAX_PATH];
    int bad = 0;
#define ENVIS(n, want) do { DWORD r_ = GetEnvironmentVariableW(n, v, MAX_PATH); if ((want) ? (!r_ || wcscmp(v, (want))) : (r_ || GetLastError() != ERROR_ENVVAR_NOT_FOUND)) { printf("FAIL: %ls is '%ls'\n", n, r_ ? v : L"(unset)"); bad++; } } while (0)
    if (planted) {
        ENVIS(L"ProgramFiles", L"C:\\Wrong");
        ENVIS(L"CommonProgramFiles", L"C:\\Wrong");
        ENVIS(L"ProgramFiles(x86)", NULL);
        ENVIS(L"CommonProgramFiles(x86)", NULL);
        ENVIS(L"ProgramW6432", L"C:\\Wrong");
        ENVIS(L"CommonProgramW6432", NULL);
        ENVIS(L"PROCESSOR_ARCHITECTURE", w32 ? L"x86" : L"Wrong");
        ENVIS(L"PROCESSOR_ARCHITEW6432", w32 ? L"Wrong" : NULL);
        return bad;
    }
    ENVIS(L"ProgramFiles", w32 ? L"C:\\Program Files (x86)" : L"C:\\Program Files");
    ENVIS(L"CommonProgramFiles", w32 ? L"C:\\Program Files (x86)\\Common Files" : L"C:\\Program Files\\Common Files");
    ENVIS(L"ProgramFiles(x86)", L"C:\\Program Files (x86)");
    ENVIS(L"CommonProgramFiles(x86)", L"C:\\Program Files (x86)\\Common Files");
    ENVIS(L"ProgramW6432", L"C:\\Program Files");
    ENVIS(L"CommonProgramW6432", L"C:\\Program Files\\Common Files");
    ENVIS(L"PROCESSOR_ARCHITECTURE", w32 ? L"x86" : L"AMD64");
    ENVIS(L"PROCESSOR_ARCHITEW6432", w32 ? L"AMD64" : NULL);
#undef ENVIS
    return bad;
}
static void test_wow64_folders(const char *exe)
{
    const BOOL w32 = sizeof(void *) == 4;
    WCHAR path[MAX_PATH], *p = NULL;
    CHECK(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, w32 ? L"C:\\Program Files (x86)" : L"C:\\Program Files"));
    CHECK(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILESX86, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, L"C:\\Program Files (x86)"));
    CHECK(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES_COMMON, NULL, SHGFP_TYPE_CURRENT, path) == S_OK &&
          !wcscmp(path, w32 ? L"C:\\Program Files (x86)\\Common Files" : L"C:\\Program Files\\Common Files"));
    CHECK(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES_COMMONX86, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !wcscmp(path, L"C:\\Program Files (x86)\\Common Files"));
    CHECK(SHGetFolderPathW(NULL, CSIDL_SYSTEMX86, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !_wcsicmp(path, L"C:\\windows\\SysWOW64"));
    CHECK(SHGetFolderPathW(NULL, CSIDL_SYSTEM, NULL, SHGFP_TYPE_CURRENT, path) == S_OK && !_wcsicmp(path, L"C:\\windows\\system32"));
    CHECK(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &p) == S_OK && p && !wcscmp(p, w32 ? L"C:\\Program Files (x86)" : L"C:\\Program Files"));
    CoTaskMemFree(p); p = NULL;
    CHECK(SHGetKnownFolderPath(&FOLDERID_ProgramFilesX86, 0, NULL, &p) == S_OK && p && !wcscmp(p, L"C:\\Program Files (x86)"));
    CoTaskMemFree(p); p = NULL;
    /* FOLDERID_ProgramFilesX64 and ProgramFilesCommonX64 are for 64-bit programs only: a 32-bit program's call
     * returns HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) on Win11 26100 (shell32:shellpath:1990,2001). */
    HRESULT hx = SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, NULL, &p);
    CHECK(w32 ? hx == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !p : hx == S_OK && p && !wcscmp(p, L"C:\\Program Files"));
    CoTaskMemFree(p); p = NULL;
    hx = SHGetKnownFolderPath(&FOLDERID_ProgramFilesCommonX64, 0, NULL, &p);
    CHECK(w32 ? hx == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !p : hx == S_OK && p && !wcscmp(p, L"C:\\Program Files\\Common Files"));
    CoTaskMemFree(p); p = NULL;
    char a[MAX_PATH] = "";
    CHECK(SHGetFolderPathA(NULL, CSIDL_PROGRAM_FILESX86, NULL, SHGFP_TYPE_CURRENT, a) == S_OK && !strcmp(a, "C:\\Program Files (x86)"));
    fails += check_wow64_env(FALSE);
    /* a child started with a block of its own */
    static const WCHAR block[] = L"ProgramFiles=C:\\Wrong\0CommonProgramFiles=C:\\Wrong\0PROCESSOR_ARCHITECTURE=IA64\0"
                                 L"PROCESSOR_ARCHITEW6432=Wrong\0ProgramW6432=C:\\Wrong\0SystemRoot=C:\\windows\0\0";
    char cmd[MAX_PATH + 16];
    snprintf(cmd, sizeof cmd, "\"%s\" wow64env", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, (void *)block, NULL, &si, &pi));
    if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    CHECK(code == 0);
}

static void test_audit_m5_shell_misc(void)
{
    /* regression (#24): SHGetKnownFolderPath NULL checks & full 16-byte GUID comparison */
    LPWSTR p = (LPWSTR)1;
    CHECK(SHGetKnownFolderPath(&FOLDERID_Desktop, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(SHGetKnownFolderPath(NULL, 0, NULL, &p) == E_INVALIDARG && p == NULL);
    GUID fake = FOLDERID_RoamingAppData;
    fake.Data4[7] ^= 0xFF;   /* same Data1..Data3, different Data4 */
    p = (LPWSTR)1;
    CHECK(SHGetKnownFolderPath(&fake, 0, NULL, &p) == (HRESULT)0x80070002 && p == NULL);
    fake = FOLDERID_Desktop;
    fake.Data2 ^= 0x0001;    /* same Data1, different Data2 */
    p = (LPWSTR)1;
    CHECK(SHGetKnownFolderPath(&fake, 0, NULL, &p) == (HRESULT)0x80070002 && p == NULL);

    /* regression (#24): SHCreateDirectoryExW/A NULL and empty paths */
    CHECK(SHCreateDirectoryExW(NULL, NULL, NULL) == ERROR_BAD_PATHNAME);
    CHECK(SHCreateDirectoryExW(NULL, L"", NULL) == ERROR_BAD_PATHNAME);
    CHECK(SHCreateDirectoryExA(NULL, NULL, NULL) == ERROR_BAD_PATHNAME);
    CHECK(SHCreateDirectoryExA(NULL, "", NULL) == ERROR_BAD_PATHNAME);

    /* regression (#24): CLSIDFromString, CoCreateGuid, StringFromGUID2 NULL safety & no garbage d4 */
    CHECK(CoCreateGuid(NULL) == E_INVALIDARG);
    WCHAR gbuf[40];
    CHECK(StringFromGUID2(NULL, gbuf, 40) == 0);
    CHECK(StringFromGUID2(&FOLDERID_Desktop, NULL, 40) == 0);
    CHECK(CLSIDFromString(L"{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", NULL) == E_INVALIDARG);
    GUID g, zero = { 0 };
    memset(&g, 0xCC, sizeof g);
    CHECK(CLSIDFromString(NULL, &g) == S_OK && memcmp(&g, &zero, sizeof g) == 0);
    memset(&g, 0xCC, sizeof g);
    CHECK(CLSIDFromString(L"not-a-guid", &g) == CO_E_CLASSSTRING && memcmp(&g, &zero, sizeof g) == 0);
    memset(&g, 0xCC, sizeof g);
    CHECK(CLSIDFromString(L"{12345678-1234-1234", &g) == CO_E_CLASSSTRING && g.Data1 == 0x12345678u && g.Data2 == 0x1234u && g.Data3 == 0x1234u && g.Data4[0] == 0xCC);
    CHECK(StringFromGUID2(&FOLDERID_Desktop, gbuf, 40) == 39);
    CHECK(CLSIDFromString(gbuf, &g) == S_OK && memcmp(&g, &FOLDERID_Desktop, sizeof g) == 0);

    /* regression (#24): truncated HDROP (<20 bytes or pFiles < 20) must not OOB read */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 8);
    CHECK(hg != NULL);
    if (hg) {
        char abuf[32] = "x";
        POINT pt = { 99, 99 };
        CHECK(DragQueryFileW((HDROP)hg, 0xFFFFFFFF, NULL, 0) == 0);
        CHECK(DragQueryFileA((HDROP)hg, 0, abuf, sizeof abuf) == 0);
        CHECK(!DragQueryPoint((HDROP)hg, &pt) && pt.x == 0 && pt.y == 0);
        GlobalFree(hg);
    }
    hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 24);
    CHECK(hg != NULL);
    if (hg) {
        DWORD *d = (DWORD *)GlobalLock(hg);
        if (d) { d[0] = 4; d[4] = 1; GlobalUnlock(hg); }   /* pFiles=4 < sizeof(DROPFILES) */
        CHECK(DragQueryFileW((HDROP)hg, 0xFFFFFFFF, NULL, 0) == 0);
        GlobalFree(hg);
    }

    /* regression (#24): Dwm* and ProcessIdToSessionId/AllocateLocallyUniqueId NULL checks */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *ice_t)(BOOL *);
        typedef HRESULT (WINAPI *gwa_t)(HWND, DWORD, void *, DWORD);
        typedef HRESULT (WINAPI *gcc_t)(DWORD *, BOOL *);
        ice_t ice = (ice_t)GetProcAddress(dwm, "DwmIsCompositionEnabled");
        gwa_t gwa = (gwa_t)GetProcAddress(dwm, "DwmGetWindowAttribute");
        gcc_t gcc = (gcc_t)GetProcAddress(dwm, "DwmGetColorizationColor");
        DWORD col = 0; BOOL opq = FALSE;
        if (ice) CHECK(ice(NULL) == E_INVALIDARG);
        if (gwa) CHECK(gwa(NULL, 9, NULL, 16) == E_INVALIDARG);
        if (gcc) { CHECK(gcc(NULL, &opq) == E_INVALIDARG); CHECK(gcc(&col, NULL) == E_INVALIDARG); }
        FreeLibrary(dwm);
    }
    SetLastError(0);
    CHECK(!ProcessIdToSessionId(GetCurrentProcessId(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!AllocateLocallyUniqueId(NULL));
}

/* Topic 384: SHChangeNotifyRegister/SHChangeNotify/SHChangeNotifyDeregister, SHGetPropertyStoreForWindow, SHAppBarMessage */
static int shcn_count;
static LONG shcn_last_ev;
static void *shcn_last_item1, *shcn_last_item2;
static int shcn_flat_hits, shcn_rec_hits, shcn_other_hits, shcn_bad_hits;
static WCHAR shcn_flat_path[MAX_PATH], shcn_rec_path[MAX_PATH];
static int shcn_burst_seen, shcn_burst_bad;
static LRESULT CALLBACK shcn_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 77) {
        shcn_count++;
        shcn_last_ev = (LONG)l;
        if (w) {
            void **items = (void **)w;
            shcn_last_item1 = items[0];
            shcn_last_item2 = items[1];
        } else {
            shcn_last_item1 = shcn_last_item2 = NULL;
        }
        return 0;
    }
    if (m == WM_APP + 78 || m == WM_APP + 79 || m == WM_APP + 80 || m == WM_APP + 81) {
        WCHAR p[MAX_PATH] = { 0 };
        if (w) {
            LPCITEMIDLIST *items = (LPCITEMIDLIST *)w;
            if (items[0]) SHGetPathFromIDListW(items[0], p);
        }
        if (m == WM_APP + 78) { shcn_flat_hits++; wcscpy(shcn_flat_path, p); }
        else if (m == WM_APP + 79) { shcn_rec_hits++; wcscpy(shcn_rec_path, p); }
        else if (m == WM_APP + 80) { shcn_other_hits++; }
        else if (m == WM_APP + 81) { shcn_bad_hits++; }
        return 0;
    }
    if (m == WM_APP + 82) {
        WCHAR p[MAX_PATH] = { 0 };
        if (w) {
            LPCITEMIDLIST *items = (LPCITEMIDLIST *)w;
            if (items[0] && SHGetPathFromIDListW(items[0], p)) {
                WCHAR expect[64];
                swprintf(expect, 64, L"burst_%04d.tmp", shcn_burst_seen);
                if (!wcsstr(p, expect)) shcn_burst_bad++;
            } else shcn_burst_bad++;
        } else shcn_burst_bad++;
        shcn_burst_seen++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_shell_notify_propstore_appbar(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = shcn_wndproc;
    wc.lpszClassName = L"TtShellNotifyTest";
    RegisterClassW(&wc);
    HWND hw1 = CreateWindowExW(0, L"TtShellNotifyTest", L"w1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND hw2 = CreateWindowExW(0, L"TtShellNotifyTest", L"w2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw1 != NULL && hw2 != NULL);

    /* SHChangeNotifyRegister / SHChangeNotify / SHChangeNotifyDeregister */
    CHECK(SHChangeNotifyRegister(NULL, SHCNRF_ShellLevel, SHCNE_ALLEVENTS, WM_APP + 77, 0, NULL) == 0);
    CHECK(SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_ALLEVENTS, 0, 0, NULL) == 0);
    CHECK(SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_ALLEVENTS, WM_APP + 77, 1, NULL) == 0);
    CHECK(!SHChangeNotifyDeregister(0) && !SHChangeNotifyDeregister(999999));

    SHChangeNotifyEntry entry = { NULL, TRUE };
    ULONG id1 = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_ASSOCCHANGED | SHCNE_CREATE, WM_APP + 77, 1, &entry);
    ULONG id2 = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_UPDATEITEM, WM_APP + 77, 1, &entry);
    CHECK(id1 != 0 && id2 != 0 && id2 > id1);

    /* synchronous delivery (SHCNF_FLUSH) */
    shcn_count = 0; shcn_last_ev = 0;
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
    CHECK(shcn_count == 1 && shcn_last_ev == SHCNE_ASSOCCHANGED);

    /* non-matching event is not delivered */
    SHChangeNotify(SHCNE_DELETE, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
    CHECK(shcn_count == 1);

    /* asynchronous delivery (SHCNF_FLUSHNOWAIT) with SHCNF_DWORD payload */
    SHChangeNotify(SHCNE_CREATE, SHCNF_DWORD | SHCNF_FLUSHNOWAIT, (void *)(ULONG_PTR)0x1234, (void *)(ULONG_PTR)0x5678);
    MSG msg;
    while (PeekMessageW(&msg, hw1, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    CHECK(shcn_count == 2 && shcn_last_ev == SHCNE_CREATE &&
          shcn_last_item1 == (void *)(ULONG_PTR)0x1234 && shcn_last_item2 == (void *)(ULONG_PTR)0x5678);

    /* deregister stops delivery and rejects double-deregister */
    CHECK(SHChangeNotifyDeregister(id1) && !SHChangeNotifyDeregister(id1));
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
    CHECK(shcn_count == 2);
    CHECK(SHChangeNotifyDeregister(id2));

    /* H2 regression: real folder PIDL matching (flat vs recursive, case-insensitive, deleted SHCNF_PATHW) */
    {
        WCHAR tmp[MAX_PATH], wdir[MAX_PATH], wsub[MAX_PATH], odir[MAX_PATH];
        WCHAR fchild[MAX_PATH], fdeep[MAX_PATH], fgone[MAX_PATH], fcase[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(wdir, MAX_PATH, L"%stt_shcn_watch_%lu", tmp, (unsigned long)GetCurrentProcessId());
        swprintf(wsub, MAX_PATH, L"%s\\sub", wdir);
        swprintf(odir, MAX_PATH, L"%stt_shcn_other_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(wdir, NULL);
        CreateDirectoryW(wsub, NULL);
        CreateDirectoryW(odir, NULL);
        swprintf(fchild, MAX_PATH, L"%s\\child.txt", wdir);
        swprintf(fcase, MAX_PATH, L"%s\\CHILD.TXT", wdir);
        swprintf(fdeep, MAX_PATH, L"%s\\deep.txt", wsub);
        swprintf(fgone, MAX_PATH, L"%s\\deleted_never_existed.txt", wdir);
        HANDLE hf = CreateFileW(fchild, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        PIDLIST_ABSOLUTE pw = ILCreateFromPathW(wdir);
        PIDLIST_ABSOLUTE po = ILCreateFromPathW(odir);
        CHECK(pw != NULL && po != NULL);
        if (pw && po) {
            BYTE bad_pidl[2] = { 1, 0 }; /* malformed cb=1 (<2): must NOT become wildcard */
            SHChangeNotifyEntry ew_flat = { pw, FALSE };
            SHChangeNotifyEntry ew_rec = { pw, TRUE };
            SHChangeNotifyEntry ew_other = { po, TRUE };
            SHChangeNotifyEntry ew_bad = { (LPCITEMIDLIST)bad_pidl, TRUE };
            ULONG r_flat = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_CREATE | SHCNE_DELETE, WM_APP + 78, 1, &ew_flat);
            ULONG r_rec = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_CREATE | SHCNE_DELETE, WM_APP + 79, 1, &ew_rec);
            ULONG r_other = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_CREATE | SHCNE_DELETE, WM_APP + 80, 1, &ew_other);
            ULONG r_bad = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_CREATE | SHCNE_DELETE, WM_APP + 81, 1, &ew_bad);
            CHECK(r_flat && r_rec && r_other && r_bad);

            shcn_flat_hits = shcn_rec_hits = shcn_other_hits = shcn_bad_hits = 0;
            shcn_flat_path[0] = shcn_rec_path[0] = 0;
            /* direct child (case-different): matches both flat & recursive, not other or malformed */
            SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSH, fcase, NULL);
            CHECK(shcn_flat_hits == 1 && shcn_rec_hits == 1 && shcn_other_hits == 0 && shcn_bad_hits == 0);
            CHECK(!_wcsicmp(shcn_flat_path, fchild) && !_wcsicmp(shcn_rec_path, fchild));

            /* grandchild: matches recursive ONLY */
            SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSH, fdeep, NULL);
            CHECK(shcn_flat_hits == 1 && shcn_rec_hits == 2 && shcn_other_hits == 0 && shcn_bad_hits == 0);
            CHECK(!_wcsicmp(shcn_rec_path, fdeep));

            /* non-existent / deleted path: still builds PIDL and matches watch_dir, never broadcasts to other_dir */
            SHChangeNotify(SHCNE_DELETE, SHCNF_PATHW | SHCNF_FLUSH, fgone, NULL);
            CHECK(shcn_flat_hits == 2 && shcn_rec_hits == 3 && shcn_other_hits == 0 && shcn_bad_hits == 0);
            CHECK(!_wcsicmp(shcn_flat_path, fgone));

            SHChangeNotifyDeregister(r_flat);
            SHChangeNotifyDeregister(r_rec);
            SHChangeNotifyDeregister(r_other);
            SHChangeNotifyDeregister(r_bad);
        }
        if (pw) ILFree(pw);
        if (po) ILFree(po);

        /* H3 regression: >256 (350) queued async notifications before pumping must not UAF/overwrite earlier slots */
        {
            SHChangeNotifyEntry ew = { NULL, TRUE };
            ULONG r_burst = SHChangeNotifyRegister(hw1, SHCNRF_ShellLevel, SHCNE_UPDATEITEM, WM_APP + 82, 1, &ew);
            CHECK(r_burst != 0);
            shcn_burst_seen = 0; shcn_burst_bad = 0;
            for (int i = 0; i < 350; i++) {
                WCHAR bp[MAX_PATH];
                swprintf(bp, MAX_PATH, L"%s\\burst_%04d.tmp", wdir, i);
                SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, bp, NULL);
            }
            while (PeekMessageW(&msg, hw1, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            CHECK(shcn_burst_seen == 350 && shcn_burst_bad == 0);
            SHChangeNotifyDeregister(r_burst);
        }

        DeleteFileW(fchild);
        RemoveDirectoryW(wsub);
        RemoveDirectoryW(wdir);
        RemoveDirectoryW(odir);
    }

    /* SHGetPropertyStoreForWindow: per-HWND IPropertyStore storing PKEY_AppUserModel_ID */
    typedef HRESULT (WINAPI *shgpsfw_t)(HWND, REFIID, void **);
    shgpsfw_t pSHGetPropertyStoreForWindow = (shgpsfw_t)GetProcAddress(GetModuleHandleA("shell32.dll"), "SHGetPropertyStoreForWindow");
    CHECK(pSHGetPropertyStoreForWindow != NULL);
    if (pSHGetPropertyStoreForWindow) {
        static const PROPERTYKEY PKEY_AppUserModel_ID_ = {
            { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 5
        };
        void *bad = (void *)0x1;
        CHECK(pSHGetPropertyStoreForWindow(hw1, &IID_IPropertyStore, NULL) == E_POINTER);
        CHECK(pSHGetPropertyStoreForWindow(NULL, &IID_IPropertyStore, &bad) == E_INVALIDARG && bad == NULL);
        CHECK(FAILED(pSHGetPropertyStoreForWindow((HWND)(ULONG_PTR)0xdead0, &IID_IPropertyStore, &bad)) && bad == NULL);
        CHECK(pSHGetPropertyStoreForWindow(hw1, &IID_IStream, &bad) == E_NOINTERFACE && bad == NULL);

        IPropertyStore *ps1 = NULL, *ps1b = NULL, *ps2 = NULL;
        CHECK(pSHGetPropertyStoreForWindow(hw1, &IID_IPropertyStore, (void **)&ps1) == S_OK && ps1 != NULL);
        CHECK(pSHGetPropertyStoreForWindow(hw2, &IID_IPropertyStore, (void **)&ps2) == S_OK && ps2 != NULL);
        if (ps1 && ps2) {
            PROPVARIANT pv, got;
            PropVariantInit(&pv); PropVariantInit(&got);
            pv.vt = VT_LPWSTR;
            pv.pwszVal = (LPWSTR)L"Titania.Launcher.TestApp";
            CHECK(IPropertyStore_SetValue(ps1, &PKEY_AppUserModel_ID_, &pv) == S_OK);
            CHECK(IPropertyStore_Commit(ps1) == S_OK);
            /* second retrieval on same HWND sees persisted value; other HWND does not */
            CHECK(pSHGetPropertyStoreForWindow(hw1, &IID_IPropertyStore, (void **)&ps1b) == S_OK && ps1b != NULL);
            if (ps1b) {
                CHECK(IPropertyStore_GetValue(ps1b, &PKEY_AppUserModel_ID_, &got) == S_OK &&
                      got.vt == VT_LPWSTR && got.pwszVal && !wcscmp(got.pwszVal, L"Titania.Launcher.TestApp"));
                PropVariantClear(&got);
                IPropertyStore_Release(ps1b);
            }
            CHECK(IPropertyStore_GetValue(ps2, &PKEY_AppUserModel_ID_, &got) == S_OK && got.vt == VT_EMPTY);
            PropVariantClear(&got);
            IPropertyStore_Release(ps1);
            IPropertyStore_Release(ps2);
        }
    }

    /* SHAppBarMessage: ABM_GETSTATE, ABM_GETTASKBARPOS, ABM_GETAUTOHIDEBAR(EX) */
    APPBARDATA abd;
    memset(&abd, 0, sizeof abd);
    abd.cbSize = sizeof abd;
    CHECK(SHAppBarMessage(ABM_GETSTATE, &abd) == 0);
    CHECK(SHAppBarMessage(ABM_GETAUTOHIDEBAR, &abd) == 0);
    CHECK(SHAppBarMessage(ABM_GETAUTOHIDEBAREX, &abd) == 0);
    abd.cbSize = 4;
    CHECK(SHAppBarMessage(ABM_GETTASKBARPOS, &abd) == 0);
    abd.cbSize = sizeof abd;
    CHECK(SHAppBarMessage(ABM_GETTASKBARPOS, &abd) != 0);
    CHECK(abd.uEdge == ABE_BOTTOM && abd.rc.left == 0 && abd.rc.right > 0 && abd.rc.top >= 0 && abd.rc.bottom > abd.rc.top);
    abd.hWnd = hw1;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) != 0);
    /* L2 regression: off-screen rect clamps without inversion */
    abd.rc.left = -500; abd.rc.right = -100; abd.rc.top = 99999; abd.rc.bottom = 100500;
    CHECK(SHAppBarMessage(ABM_QUERYPOS, &abd) != 0);
    CHECK(abd.rc.left >= 0 && abd.rc.left <= abd.rc.right && abd.rc.top >= 0 && abd.rc.top <= abd.rc.bottom);
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd) != 0);
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd) != 0);

    if (hw1) DestroyWindow(hw1);
    if (hw2) DestroyWindow(hw2);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "verify-cache")) return verify_cache();
    if (argc > 1 && !strcmp(argv[1], "record")) return record_main();
    if (argc > 1 && !strcmp(argv[1], "noop")) return 0;
    if (argc > 1 && !strcmp(argv[1], "wow64env")) return check_wow64_env(TRUE);
    CoInitialize(NULL);
    test_shell_folders();
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    test_redirect(exe);
    test_wow64_folders(exe);
    test_default_handlers();
    test_handlers_once(exe);
    test_shellexecute_verbs();
    test_hostopen();
    test_audit_m5_shell_misc();
    test_shell_notify_propstore_appbar();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("SHELLDEFAULTS OK\n");
    return 0;
}
