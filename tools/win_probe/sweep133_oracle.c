/*
 * sweep133_oracle.c - suite "q1440disk2": the registry with hive files that are in use or on a full volume (questions 87 and
 * 88), sections over sparse files and beyond the free space (82), a certificate file store on a full volume (8), and console
 * input (86). The volume is a virtual disk of 64 MB in the temporary folder. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <wincrypt.h>
#include <shellapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#endif

static BYTE g_data[0x100000];
static WCHAR *P(int slot, const WCHAR *root, const WCHAR *name)
{
    static WCHAR p[6][700];
    _snwprintf(p[slot], 700, L"%ls\\%ls", root, name);
    return p[slot];
}
static HANDLE mk(const WCHAR *path, DWORD size)
{
    DWORD n;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    while (h != INVALID_HANDLE_VALUE && size) { DWORD z = size > sizeof g_data ? (DWORD)sizeof g_data : size; if (!WriteFile(h, g_data, z, &n, NULL) || !n) break; size -= n; }
    return h;
}
static LONGLONG size_of(const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &d)) return -1;
    return ((LONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
static void privilege(const WCHAR *name)
{
    TOKEN_PRIVILEGES tp;
    HANDLE t;
    tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    if (LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(t);
}
/* ==== the volumes ==== */
static WCHAR g_n[8] = L"Q:", g_vhd[MAX_PATH];
static int is_ours(const WCHAR *drive, const WCHAR *label)
{
    WCHAR r[8], l[64] = L"";
    ULARGE_INTEGER tot;
    _snwprintf(r, 8, L"%ls\\", drive);
    return GetVolumeInformationW(r, l, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(l, label) && GetDiskFreeSpaceExW(r, NULL, &tot, NULL) && tot.QuadPart < (label[5] == L'F' ? 7000ULL : 400ULL) << 20;
}
static DWORD diskpart(const WCHAR *script)
{
    WCHAR f[MAX_PATH], cmd[MAX_PATH + 40];
    char a[1600];
    DWORD n, code = 0xFFFF;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE h = CreateFileW(path_in(f, L"dp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WideCharToMultiByte(CP_ACP, 0, script, -1, a, sizeof a, NULL, NULL);
    WriteFile(h, a, (DWORD)strlen(a), &n, NULL);
    CloseHandle(h);
    _snwprintf(cmd, MAX_PATH + 40, L"diskpart.exe /s \"%ls\"", f);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0x10000 | GetLastError();
    if (WaitForSingleObject(pi.hProcess, 14000)) TerminateProcess(pi.hProcess, 1);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}
static ULONGLONG free_kb(const WCHAR *drive)
{
    ULARGE_INTEGER a;
    a.QuadPart = 0;
    GetDiskFreeSpaceExW(drive, &a, NULL, NULL);
    return a.QuadPart >> 10;
}
static DWORD fill(const WCHAR *path)       /* until nothing more goes in; returns the last error */
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL);
    DWORD z = sizeof g_data, n, e = 0;
    SetFilePointer(h, 0, NULL, FILE_END);
    while (z >= 512) if (!WriteFile(h, g_data, z, &n, NULL)) { e = GetLastError(); z /= 2; }
    CloseHandle(h);
    return e;
}
/* 0 detach, 1 attach read-only for good; the result is a Win32 error */
static DWORD disk(int attach)
{
    struct { ULONG device; GUID vendor; } type;
    PF(DWORD, (WINAPI *open_))(void *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
    PF(DWORD, (WINAPI *att))(HANDLE, void *, DWORD, ULONG, void *, OVERLAPPED *);
    PF(DWORD, (WINAPI *det))(HANDLE, DWORD, ULONG);
    HMODULE m = LoadLibraryW(L"virtdisk.dll");
    HANDLE h = NULL;
    DWORD e;
    if (!m) return GetLastError();
    open_ = GET(m, "OpenVirtualDisk"); att = GET(m, "AttachVirtualDisk"); det = GET(m, "DetachVirtualDisk");
    memset(&type, 0, sizeof type);
    e = open_(&type, g_vhd, attach ? 0x000D0000 : 0x003F0000, 0, NULL, &h);
    if (e) return 0x10000 | e;
    e = attach ? att(h, NULL, 1 | 4, 0, NULL, NULL) : det(h, 0, 0);
    CloseHandle(h);
    return e;
}

/* ==== question 88: hive files that are loaded already ==== */
static WCHAR g_hv[4][MAX_PATH];
static DWORD WINAPI hold(HKEY root, const WCHAR *name, const WCHAR *ev)    /* another process: holds a key until told to end */
{
    HKEY k;
    DWORD v = 0, n = 4;
    WCHAR b[80];
    LONG e = RegOpenKeyExW(root, name, 0, KEY_ALL_ACCESS, &k);
    HANDLE up, go;
    _snwprintf(b, 80, L"%ls_up", ev); up = OpenEventW(EVENT_ALL_ACCESS, FALSE, b);
    _snwprintf(b, 80, L"%ls_go", ev); go = OpenEventW(EVENT_ALL_ACCESS, FALSE, b);
    SetEvent(up);
    WaitForSingleObject(go, 8000);
    if (!e) { e = RegQueryValueExW(k, L"v", NULL, NULL, (BYTE *)&v, &n); if (!e) e = 0x1000 + (LONG)v; }
    return (DWORD)e;
}
static HANDLE helper(const WCHAR *fmt, ...)
{
    WCHAR me[MAX_PATH], a[1200], cmd[1600];
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    va_list ap;
    va_start(ap, fmt); _vsnwprintf(a, 1200, fmt, ap); va_end(ap);
    GetModuleFileNameW(NULL, me, MAX_PATH);
    _snwprintf(cmd, 1600, L"\"%ls\" hv %ls", me, a);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD ended(HANDLE p) { DWORD c = 0xFFFF; if (WaitForSingleObject(p, 8000)) TerminateProcess(p, 0xFFFE); GetExitCodeProcess(p, &c); CloseHandle(p); return c; }
static int hv_main(int argc, WCHAR **v)
{
    HKEY k;
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    if (argc == 5 && !wcscmp(v[2], L"load")) return (int)RegLoadKeyW(HKEY_USERS, v[3], v[4]);
    if (argc == 5 && !wcscmp(v[2], L"app")) return (int)RegLoadAppKeyW(v[4], &k, KEY_ALL_ACCESS, (DWORD)_wtoi(v[3]), 0);
    if (argc == 4 && !wcscmp(v[2], L"unload")) return (int)RegUnLoadKeyW(HKEY_USERS, v[3]);
    if (argc == 5 && !wcscmp(v[2], L"hold")) return (int)hold(HKEY_USERS, v[3], v[4]);
    return 0xFFFD;
}
static LONG make_hive(const WCHAR *file, DWORD value)       /* a hive with v=value, the keys sub, r1, r2 and s1 to s9 */
{
    static const WCHAR src[] = L"Software\\Q1440hv";
    HKEY k, s;
    LONG e;
    int i;
    RegDeleteTreeW(HKEY_CURRENT_USER, src);
    e = RegCreateKeyExW(HKEY_CURRENT_USER, src, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    if (e) return e;
    RegSetValueExW(k, L"v", 0, REG_DWORD, (BYTE *)&value, 4);
    for (i = 0; i < 12; i++) { WCHAR n[8]; if (i > 8) wcscpy(n, i == 9 ? L"sub" : i == 10 ? L"r1" : L"r2"); else _snwprintf(n, 8, L"s%d", i + 1); if (!RegCreateKeyExW(k, n, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &s, NULL)) { RegSetValueExW(s, L"v", 0, REG_DWORD, (BYTE *)&value, 4); RegCloseKey(s); } }
    DeleteFileW(file);
    e = RegSaveKeyExW(k, file, NULL, REG_LATEST_FORMAT);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, src);
    return e;
}
static LONG value_of(HKEY root, const WCHAR *key)
{
    DWORD v = 0, n = 4;
    LONG e = RegGetValueW(root, key, L"v", RRF_RT_REG_DWORD, NULL, &v, &n);
    return e ? -e : (LONG)v;
}
#define A L"Q1440a"
#define B L"Q1440b"
static void clean_hives(void) { RegUnLoadKeyW(HKEY_USERS, A); RegUnLoadKeyW(HKEY_USERS, B); RegUnLoadKeyW(HKEY_LOCAL_MACHINE, A); }
static void grp_hives(int arg)
{
    PF(NTS, (WINAPI *unload2))(OAttr *, ULONG) = GET(g_nt, "NtUnloadKey2");
    static const char *const ln[] = { "first", "loaded.other_name.same_process", "loaded.other_name.second_process", "loaded.same_name.same_file", "loaded.same_name.other_file", "loaded.under_HKLM", "loaded.RegLoadAppKey", "loaded.RegLoadAppKey.second_process", "app_loaded.RegLoadKey", "app_loaded.RegLoadKey.second_process", "app_loaded.RegLoadAppKey.same_process", "app_loaded.RegLoadAppKey.second_process", "app_loaded_exclusive.RegLoadAppKey.same_process", "app_loaded_exclusive.RegLoadAppKey.second_process", "app_loaded.RegLoadAppKey_exclusive", "missing_file", "text_file", "empty_file", "bad_name.backslash", "root_is_a_subkey" };
    static const char *const fn[] = { "CreateFileW.read_share_all", "CreateFileW.attributes_only", "DeleteFileW", "MoveFileW", "CopyFileW.from", "CopyFileW.onto" };
    static const char *const un[] = { "normal", "own_handle_to_root", "own_handle_to_subkey", "other_process_holds_root", "other_process_holds_subkey", "other_process_holds_subkey.NtUnloadKey2_force", "own_handle.NtUnloadKey2_force", "missing", "a_subkey_of_it", "from_a_second_process", "twice" };
    static const char *const rn[] = { "root.by_parent_and_name", "root.by_own_handle", "subkey", "subkey.open_elsewhere", "subkey.name_exists", "app_hive_root", "HKCU_Software_subkey", "subkey.bad_name_backslash" };
    int i;
    (void)arg;
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    for (i = 0; i < 4; i++) { WCHAR n[12]; _snwprintf(n, 12, L"h%d.hiv", i); path_in(g_hv[i], n); }
    clean_hives();
    { LONG m = make_hive(g_hv[0], 100), m1 = make_hive(g_hv[1], 101); INFO("setup", "RegSaveKeyEx=%ld,%ld", m, m1); }
    for (i = 0; i < 20; i++) {
        HKEY k = NULL, k2 = NULL;
        LONG first = 0, v;
        if (!CASE("load.%s", ln[i])) continue;
        clean_hives();
        if (i >= 1 && i <= 7) first = RegLoadKeyW(HKEY_USERS, A, g_hv[0]);
        if (i >= 8 && i <= 14) first = RegLoadAppKeyW(g_hv[0], &k, KEY_ALL_ACCESS, i == 12 || i == 13 ? REG_PROCESS_APPKEY : 0, 0);
        switch (i) {
        case 0: CALL(RegLoadKeyW(HKEY_USERS, A, g_hv[0])); break;
        case 1: case 8: CALL(RegLoadKeyW(HKEY_USERS, B, g_hv[0])); break;
        case 2: case 9: CALL(ended(helper(L"load " B L" \"%ls\"", g_hv[0]))); break;
        case 3: CALL(RegLoadKeyW(HKEY_USERS, A, g_hv[0])); break;
        case 4: CALL(RegLoadKeyW(HKEY_USERS, A, g_hv[1])); break;
        case 5: CALL(RegLoadKeyW(HKEY_LOCAL_MACHINE, A, g_hv[0])); break;
        case 6: case 10: case 12: CALL(RegLoadAppKeyW(g_hv[0], &k2, KEY_ALL_ACCESS, 0, 0)); break;
        case 7: case 11: case 13: CALL(ended(helper(L"app 0 \"%ls\"", g_hv[0]))); break;
        case 14: CALL(RegLoadAppKeyW(g_hv[0], &k2, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0)); break;
        case 15: CALL(RegLoadKeyW(HKEY_USERS, A, L"C:\\no_such_q1440.hiv")); break;
        case 16: CALL(RegLoadKeyW(HKEY_USERS, A, L"C:\\Windows\\win.ini")); break;
        case 17: CloseHandle(CreateFileW(g_hv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); CALL(RegLoadKeyW(HKEY_USERS, A, g_hv[3])); break;
        case 18: CALL(RegLoadKeyW(HKEY_USERS, A L"\\x", g_hv[0])); break;
        case 19: RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &k); CALL(RegLoadKeyW(k, A, g_hv[0])); break;
        }
        v = i == 1 || i == 2 || i == 8 || i == 9 ? value_of(HKEY_USERS, B) : i == 5 ? value_of(HKEY_LOCAL_MACHINE, A) : i < 6 ? value_of(HKEY_USERS, A) : k2 ? value_of(k2, NULL) : 0;
        ROW("first_load=%ld value_there=%ld", first, v);
        if (k) RegCloseKey(k);
        if (k2) RegCloseKey(k2);
    }
    for (i = 0; i < 6; i++) {
        HANDLE h;
        if (!CASE("file_of_a_loaded_hive.%s", fn[i])) continue;
        clean_hives();
        RegLoadKeyW(HKEY_USERS, A, g_hv[0]);
        if (i < 2) { CALL((h = CreateFileW(g_hv[0], i ? 0 : GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        if (i == 2) CALL(DeleteFileW(g_hv[0]));
        if (i == 3) CALL(MoveFileW(g_hv[0], g_hv[3]));
        if (i == 4) CALL(CopyFileW(g_hv[0], g_hv[3], FALSE));
        if (i == 5) CALL(CopyFileW(g_hv[1], g_hv[0], FALSE));
        ROW("-");
        clean_hives();
        if (g_ret) make_hive(g_hv[0], 100);
    }
    for (i = 0; i < 11; i++) {
        HKEY k = NULL;
        HANDLE up = NULL, go = NULL, p = NULL;
        WCHAR ev[40], b[80];
        LONG after, u2;
        DWORD hc = 0;
        OAttr oa; UStr us;
        if (!CASE("unload.%s", un[i])) continue;
        clean_hives();
        if (i != 7) RegLoadKeyW(HKEY_USERS, A, g_hv[0]);
        if (i == 1 || i == 2 || i == 6) RegOpenKeyExW(HKEY_USERS, i == 1 ? A : A L"\\sub", 0, KEY_ALL_ACCESS, &k);
        if (i >= 3 && i <= 5) {
            _snwprintf(ev, 40, L"Local\\q1440hv%lu_%d", GetCurrentProcessId(), i);
            _snwprintf(b, 80, L"%ls_up", ev); up = CreateEventW(NULL, TRUE, FALSE, b); _snwprintf(b, 80, L"%ls_go", ev); go = CreateEventW(NULL, TRUE, FALSE, b);
            p = helper(L"hold %ls %ls", i == 3 ? A : A L"\\sub", ev);
            WaitForSingleObject(up, 5000);
        }
        us.Buffer = (WCHAR *)L"\\Registry\\User\\" A; us.Length = (USHORT)(2 * wcslen(us.Buffer)); us.MaximumLength = us.Length + 2;
        memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &us; oa.Attributes = 0x40;
        if (i == 5 || i == 6) CALL(unload2(&oa, 1));
        else if (i == 9) CALL(ended(helper(L"unload " A)));
        else { if (i == 10) RegUnLoadKeyW(HKEY_USERS, A); CALL(RegUnLoadKeyW(HKEY_USERS, i == 8 ? A L"\\sub" : A)); }
        after = value_of(HKEY_USERS, A);
        if (p) { SetEvent(go); hc = ended(p); CloseHandle(up); CloseHandle(go); }
        u2 = k ? value_of(k, NULL) : 0;
        if (k) RegCloseKey(k);
        if (i == 5 || i == 6) ROWST("hive_still_there=%ld holder_reads=%lX own_handle_reads=%ld unload_afterwards=%ld", after, hc, u2, RegUnLoadKeyW(HKEY_USERS, A));
        else ROW("hive_still_there=%ld holder_reads=%lX own_handle_reads=%ld unload_afterwards=%ld", after, hc, u2, RegUnLoadKeyW(HKEY_USERS, A));
    }
    for (i = 0; i < 8; i++) {
        HKEY k = NULL, u = NULL, o = NULL;
        LONG a, b;
        if (!CASE("rename.%s", rn[i])) continue;
        clean_hives();
        if (i != 5) RegLoadKeyW(HKEY_USERS, A, g_hv[0]);
        if (i == 6) { RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440r\\r1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, NULL); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440r", 0, KEY_ALL_ACCESS, &k); }
        else if (i == 5) RegLoadAppKeyW(g_hv[0], &k, KEY_ALL_ACCESS, 0, 0);
        else RegOpenKeyExW(HKEY_USERS, A, 0, KEY_ALL_ACCESS, &k);
        RegOpenKeyExW(HKEY_USERS, NULL, 0, KEY_ALL_ACCESS, &u);
        if (i == 3) RegOpenKeyExW(k, L"r1", 0, KEY_ALL_ACCESS, &o);
        CALL(RegRenameKey(i == 0 ? u : k, i == 0 ? A : i == 1 || i == 5 ? NULL : L"r1", i == 0 || i == 1 || i == 5 ? L"Q1440x" : i == 4 ? L"r2" : i == 7 ? L"a\\b" : L"new"));
        a = value_of(HKEY_USERS, A); b = i == 0 || i == 1 ? value_of(HKEY_USERS, L"Q1440x") : value_of(k, L"new");
        ROW("old_root_value=%ld value_under_the_new_name=%ld", a, b);
        if (o) RegCloseKey(o);
        if (k) RegCloseKey(k);
        if (u) RegCloseKey(u);
        RegUnLoadKeyW(HKEY_USERS, L"Q1440x"); clean_hives();
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Q1440r");
        make_hive(g_hv[0], 100);
    }
    if (CASE("replace.sequence")) {        /* one case with every step in its row, because each step needs the one before */
        WCHAR n1[MAX_PATH], n2[MAX_PATH], o1[MAX_PATH], o2[MAX_PATH];
        LONG r[6], v1, v2, v3;
        DWORD f[5];
        path_in(n1, L"n1.hiv"); path_in(n2, L"n2.hiv"); path_in(o1, L"o1.hiv"); path_in(o2, L"o2.hiv");
        clean_hives();
        r[0] = make_hive(n1, 201); make_hive(n2, 202);
        r[1] = RegLoadKeyW(HKEY_USERS, A, g_hv[0]);
        CALL(RegReplaceKeyW(HKEY_USERS, A, n1, o1)); r[2] = (LONG)g_ret; v1 = value_of(HKEY_USERS, A);
        CALL(RegReplaceKeyW(HKEY_USERS, A, n2, o2)); v2 = value_of(HKEY_USERS, A);
        f[0] = GetFileAttributesW(n1); f[1] = GetFileAttributesW(o1); f[2] = GetFileAttributesW(n2); f[3] = GetFileAttributesW(o2); f[4] = GetFileAttributesW(g_hv[0]);
        r[3] = RegUnLoadKeyW(HKEY_USERS, A);
        r[4] = RegLoadKeyW(HKEY_USERS, A, g_hv[0]); v3 = value_of(HKEY_USERS, A);
        RegUnLoadKeyW(HKEY_USERS, A);
        ROW("first=%ld value_after_first=%ld value_after_second=%ld files: n1=%d o1=%d n2=%d o2=%d hive=%d unload=%ld load_again=%ld value=%ld save,load=%ld,%ld", r[2], v1, v2, f[0] != ~0u, f[1] != ~0u, f[2] != ~0u, f[3] != ~0u, f[4] != ~0u, r[3], r[4], v3, r[0], r[1]);
        clean_hives(); make_hive(g_hv[0], 100);
    }
    for (i = 0; i < 7; i++) {
        static const char *const n[] = { "subkey_NULL_with_root_handle", "not_the_root_of_a_hive", "new_file_missing", "new_file_no_hive", "old_file_exists", "new_file_is_loaded", "app_hive" };
        WCHAR n1[MAX_PATH], o1[MAX_PATH];
        HKEY k = NULL;
        LONG v, d;
        if (!CASE("replace.%s", n[i])) continue;
        path_in(n1, L"n1.hiv"); path_in(o1, L"o1.hiv");
        clean_hives(); DeleteFileW(o1); make_hive(n1, 201);
        if (i == 6) RegLoadAppKeyW(g_hv[0], &k, KEY_ALL_ACCESS, 0, 0); else { RegLoadKeyW(HKEY_USERS, A, g_hv[0]); if (!i) RegOpenKeyExW(HKEY_USERS, A, 0, KEY_ALL_ACCESS, &k); }
        if (i == 2) DeleteFileW(n1);
        if (i == 4) CloseHandle(CreateFileW(o1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        if (i == 5) RegLoadKeyW(HKEY_USERS, B, n1);
        CALL(RegReplaceKeyW(k ? k : HKEY_USERS, k ? NULL : i == 1 ? A L"\\sub" : A, i == 3 ? L"C:\\Windows\\win.ini" : n1, o1));
        v = k ? value_of(k, NULL) : value_of(HKEY_USERS, A);
        if (k) RegCloseKey(k);
        d = RegUnLoadKeyW(HKEY_USERS, A);
        ROW("value_now=%ld old_file=%d unload=%ld", v, GetFileAttributesW(o1) != INVALID_FILE_ATTRIBUTES, d);
        clean_hives(); make_hive(g_hv[0], 100);
    }
    clean_hives();
}

/* ==== the full volume ==== */
typedef NTS (WINAPI *ncs_t)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
static int make_volume(void)
{
    WCHAR script[900];
    DWORD code;
    int i;
    path_in(g_vhd, L"v.vhdx");
    if (is_ours(g_n, L"Q1440N")) return 1;
    if ((GetLogicalDrives() >> 16) & 1) { INFO("setup", "the drive letter is taken"); return 0; }
    _snwprintf(script, 900, L"create vdisk file=\"%ls\" maximum=200 type=expandable\r\nselect vdisk file=\"%ls\"\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary size=64\r\nformat fs=ntfs quick label=Q1440N\r\nassign letter=Q\r\n", g_vhd, g_vhd);
    code = diskpart(script);
    for (i = 0; i < 20 && !is_ours(g_n, L"Q1440N"); i++) Sleep(100);
    INFO("setup", "diskpart=%lu ntfs=%d free_kb=%llu", code, is_ours(g_n, L"Q1440N"), free_kb(g_n));
    return is_ours(g_n, L"Q1440N");
}
static void put_xp(char *d) { sprintf(d, "params=%lu [%llX, addr=%d, %llX]", g_xn, (unsigned long long)g_xp[0], g_xp[1] != 0, (unsigned long long)g_xp[2]); }
static void grp_sections(int arg)
{
    PF(NTS, (WINAPI *ext))(HANDLE, LARGE_INTEGER *) = GET(g_nt, "NtExtendSection");
    ncs_t ncs = (ncs_t)GET(g_nt, "NtCreateSection");
    static const char *const fk[] = { "normal", "sparse" };
    static const struct { const char *n; LONGLONG v; } sz[] = { { "8K", 0x2000 }, { "32M", 32 << 20 }, { "256M_beyond_the_free_space", 256 << 20 }, { "1T", 1ll << 40 } };
    int s, i;
    (void)arg;
    if (!make_volume()) return;
    for (s = 0; s < 2; s++) for (i = 0; i < 4; i++) {
        HANDLE f, m = NULL;
        LARGE_INTEGER z;
        DWORD n;
        NTS c;
        LONGLONG a, r;
        ULONGLONG fr;
        WCHAR *p = P(0, g_n, L"sec.bin");
        int k;
        for (k = 0; k < 2; k++) {
            if (!CASE("%s_file.%s.%s", fk[s], k ? "NtCreateSection" : "NtExtendSection", sz[i].n)) continue;
            f = mk(p, 4096);
            if (s) DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
            fr = free_kb(g_n);
            z.QuadPart = k ? sz[i].v : 4096;
            if (k) { CALL(ncs(&m, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, SEC_COMMIT, f)); c = 0; }
            else { c = ncs(&m, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, SEC_COMMIT, f); z.QuadPart = sz[i].v; CALL(ext(m, &z)); }
            r = g_ret; a = size_of(p);
            g_ret = r;
            ROWST("create=%08lX size_argument=%llX file_size_afterwards=%llX taken_kb=%lld", c, z.QuadPart, a, (LONGLONG)(fr - free_kb(g_n)));
            if (m) CloseHandle(m);
            CloseHandle(f); DeleteFileW(p); m = NULL;
        }
    }
    {       /* the extended part of a sparse file, while the volume is full */
        static const char *const st[] = { "read_first_page", "read_a_hole", "write_a_hole", "write_a_hole_again", "write_the_stored_page", "FlushViewOfFile", "write_a_hole_with_room_again", "read_back" };
        HANDLE f, m = NULL;
        LARGE_INTEGER z;
        DWORD n, fe;
        BYTE *v;
        NTS c1, c2;
        char x[120];
        f = mk(P(0, g_n, L"sp.bin"), 4096);
        DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
        z.QuadPart = 4096; c1 = ncs(&m, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, SEC_COMMIT, f);
        z.QuadPart = 256 << 20; c2 = ext(m, &z);
        v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        fe = fill(P(3, g_n, L"fill.bin"));
        INFO("full.start", "create=%08lX extend=%08lX view=%d fill_error=%lu free_kb=%llu", c1, c2, v != NULL, fe, free_kb(g_n));
        for (i = 0; i < 8; i++) {
            if (!CASE("full.sparse_view.%s", st[i])) continue;
            if (!v) { SKIPROW("no_view"); continue; }
            if (i == 6) DeleteFileW(P(3, g_n, L"fill.bin"));
            if (i == 0) CALL(((volatile BYTE *)v)[0]);
            if (i == 1) CALL(((volatile BYTE *)v)[0x4000000]);
            if (i == 2 || i == 3 || i == 6) CALL(((volatile BYTE *)v)[0x5000000] = 9);
            if (i == 4) CALL(((volatile BYTE *)v)[1] = 9);
            if (i == 5) CALL(FlushViewOfFile(v, 0));
            if (i == 7) CALL(((volatile BYTE *)v)[0x5000000]);
            put_xp(x);
            ROW("%s", g_exc ? x : "-");
        }
        if (v) UnmapViewOfFile(v);
        if (m) CloseHandle(m);
        CloseHandle(f);
        DeleteFileW(P(0, g_n, L"sp.bin")); DeleteFileW(P(3, g_n, L"fill.bin"));
    }
}
static void grp_fullreg(int arg)
{
    static const char *const hn[] = { "loaded_hive", "app_hive" };
    static const char *const on[] = { "RegSetValueEx.new_4_bytes", "RegSetValueEx.same_size", "RegSetValueEx.60000_bytes", "RegCreateKeyEx", "RegCreateKeyEx.volatile", "RegSetValueEx.in_volatile_key", "RegDeleteValue", "RegDeleteKey", "RegRenameKey", "RegFlushKey", "RegSetValueEx.until_it_fails", "after_that.RegSetValueEx.4_bytes", "after_that.RegCreateKeyEx", "after_that.RegCreateKeyEx.volatile", "after_that.RegSetValueEx.in_volatile_key", "after_that.RegDeleteValue", "after_that.RegDeleteKey", "after_that.RegRenameKey", "after_that.RegFlushKey", "after_that.RegSaveKeyEx_to_the_full_volume", "after_that.RegReplaceKey" };
    static BYTE big[60000];
    int h, i, n;
    (void)arg;
    if (!make_volume()) return;
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    for (h = 0; h < 2; h++) {
        WCHAR f[MAX_PATH], nf[MAX_PATH], of[MAX_PATH], sf[MAX_PATH];
        HKEY k = NULL, vol = NULL, x;
        LONG e, e2, last = 0;
        DWORD fe, d, v = 7;
        int count = 0;
        LONGLONG s0, s1;
        _snwprintf(f, MAX_PATH, L"Q:\\h%d.hiv", h); _snwprintf(nf, MAX_PATH, L"Q:\\n%d.hiv", h); _snwprintf(of, MAX_PATH, L"Q:\\o%d.hiv", h); _snwprintf(sf, MAX_PATH, L"Q:\\s%d.hiv", h);
        if (!h) RegUnLoadKeyW(HKEY_USERS, A);
        e = make_hive(f, 100); make_hive(nf, 300);
        if (h) e2 = RegLoadAppKeyW(f, &k, KEY_ALL_ACCESS, 0, 0); else { e2 = RegLoadKeyW(HKEY_USERS, A, f); RegOpenKeyExW(HKEY_USERS, A, 0, KEY_ALL_ACCESS, &k); }
        fe = fill(P(3, g_n, L"fill.bin"));
        s0 = size_of(f);
        INFO(h ? "app_hive.start" : "loaded_hive.start", "make=%ld load=%ld fill_error=%lu free_kb=%llu hive_file=%lld", e, e2, fe, free_kb(g_n), s0);
        for (i = 0; i < 21; i++) {
            LONG r2 = 0;
            if (!CASE("%s.%s", hn[h], on[i])) continue;
            if (!k) { SKIPROW("no_key"); continue; }
            fill(P(3, g_n, L"fill.bin"));
            switch (i) {
            case 0: case 11: CALL(RegSetValueExW(k, i ? L"later" : L"new", 0, REG_DWORD, (BYTE *)&v, 4)); break;
            case 1: CALL(RegSetValueExW(k, L"v", 0, REG_DWORD, (BYTE *)&v, 4)); break;
            case 2: CALL(RegSetValueExW(k, L"big", 0, REG_BINARY, big, sizeof big)); break;
            case 3: case 12: CALL(RegCreateKeyExW(k, i == 3 ? L"nk" : L"nk2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &x, &d)); if (!g_ret) RegCloseKey(x); break;
            case 4: case 13: CALL(RegCreateKeyExW(k, i == 4 ? L"vk" : L"vk2", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &vol, &d)); break;
            case 5: case 14: CALL(RegSetValueExW(vol, i == 5 ? L"a" : L"b", 0, REG_BINARY, big, 5000)); break;
            case 6: CALL(RegDeleteValueW(k, L"new")); break;
            case 15: CALL(RegDeleteValueW(k, L"f0")); break;
            case 7: case 16: CALL(RegDeleteKeyW(k, i == 7 ? L"s1" : L"s2")); break;
            case 8: case 17: CALL(RegRenameKey(k, i == 8 ? L"s3" : L"s4", i == 8 ? L"a_new_and_longer_name" : L"another_new_and_longer_name")); break;
            case 9: case 18: CALL(RegFlushKey(k)); break;
            case 10: for (n = 0; n < 3000; n++) { WCHAR nm[12]; _snwprintf(nm, 12, L"f%d", n); last = RegSetValueExW(k, nm, 0, REG_BINARY, big, 4000); if (last) break; if (n % 50 == 49) { r2 = RegFlushKey(k); if (r2) { n++; break; } } } count = n; CALL(last); break;
            case 19: CALL(RegSaveKeyExW(k, sf, NULL, REG_LATEST_FORMAT)); break;
            case 20: CALL(RegReplaceKeyW(h ? k : HKEY_USERS, h ? NULL : A, nf, of)); break;
            }
            if (i == 10) ROW("values_written=%d RegFlushKey=%ld", count, r2);
            else ROW("free_kb=%llu", free_kb(g_n));
        }
        s1 = size_of(f);
        if (vol) RegCloseKey(vol);
        if (k) { LONG c = RegCloseKey(k), u = h ? 0 : RegUnLoadKeyW(HKEY_USERS, A); INFO(h ? "app_hive.close" : "loaded_hive.close", "close=%ld unload=%ld hive_file=%lld", c, u, s1); }
        DeleteFileW(P(3, g_n, L"fill.bin"));
        if (CASE("%s.loaded_again_with_room", hn[h])) {
            LONG vv = 0; DWORD nv = 0, nk = 0;
            k = NULL;
            if (h) CALL(RegLoadAppKeyW(f, &k, KEY_ALL_ACCESS, 0, 0)); else { CALL(RegLoadKeyW(HKEY_USERS, A, f)); RegOpenKeyExW(HKEY_USERS, A, 0, KEY_ALL_ACCESS, &k); }
            if (k) { vv = value_of(k, NULL); RegQueryInfoKeyW(k, NULL, NULL, NULL, &nk, NULL, NULL, &nv, NULL, NULL, NULL, NULL); RegCloseKey(k); }
            ROW("v=%ld keys=%lu values=%lu values_written=%d", vv, nk, nv, count);
            if (!h) RegUnLoadKeyW(HKEY_USERS, A);
        }
        DeleteFileW(f);
    }
    {
        static const char *const n2[] = { "add_then_COMMIT", "add_then_close", "add" };
        HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT"), st;
        for (i = 0; i < 3; i++) {
            PCCERT_CONTEXT c = NULL;
            WCHAR *p = P(1, g_n, L"c.sst");
            BOOL add = TRUE, cl = -1;
            LONGLONG s0, s1, r;
            DWORD e, ce = 0;
            int j;
            if (!CASE("certificate_store.%s", n2[i])) continue;
            DeleteFileW(p);
            st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); c = CertEnumCertificatesInStore(root, NULL); CertAddCertificateContextToStore(st, c, CERT_STORE_ADD_ALWAYS, NULL);
            CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, p, 0); CertCloseStore(st, 0);
            s0 = size_of(p);
            st = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_FILE_STORE_COMMIT_ENABLE_FLAG, p);
            fill(P(3, g_n, L"fill.bin"));
            for (j = 0; j < 30 && add; j++) add = CertAddCertificateContextToStore(st, c, CERT_STORE_ADD_ALWAYS, NULL);
            if (i == 0) CALL(CertControlStore(st, 0, CERT_STORE_CTRL_COMMIT, NULL));
            if (i == 1) CALL(CertCloseStore(st, 0));
            if (i == 2) CALL(add);
            r = g_ret; e = g_err; s1 = size_of(p);
            if (i != 1) { SetLastError(SEED); cl = CertCloseStore(st, 0); ce = GetLastError(); }
            g_ret = r; g_err = e;
            ROW("added=%d of 30 file_size: before=%lld after=%lld after_close=%lld CertCloseStore=%d/%lX", j - !add, s0, s1, size_of(p), cl, ce);
            DeleteFileW(P(3, g_n, L"fill.bin"));
        }
    }
    INFO("detach", "%lu", disk(0));
}
static HANDLE g_in;
static void con_open(void)
{
    HANDLE std = GetStdHandle(STD_OUTPUT_HANDLE);
    FreeConsole();
    AllocConsole();             /* a console of our own: nobody else reads from it */
    SetStdHandle(STD_OUTPUT_HANDLE, std);
    g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
}

static void con_type(const WCHAR *s)
{
    INPUT_RECORD r[2];
    DWORD n;
    for (; *s; s++) {
        memset(r, 0, sizeof r);
        r[0].EventType = r[1].EventType = KEY_EVENT;
        r[0].Event.KeyEvent.bKeyDown = TRUE;
        r[0].Event.KeyEvent.wRepeatCount = r[1].Event.KeyEvent.wRepeatCount = 1;
        r[0].Event.KeyEvent.uChar.UnicodeChar = r[1].Event.KeyEvent.uChar.UnicodeChar = *s;
        r[0].Event.KeyEvent.wVirtualKeyCode = r[1].Event.KeyEvent.wVirtualKeyCode = *s == '\r' ? VK_RETURN : 0;
        WriteConsoleInputW(g_in, r, 2, &n);
    }
}
typedef struct { int wide; DWORD want, n, err; BOOL ret; volatile LONG done; BYTE b[128]; } Rd;
static DWORD WINAPI con_reader(void *q)
{
    Rd *r = q;
    SetLastError(SEED);
    r->ret = r->wide ? ReadConsoleW(g_in, r->b, r->want, &r->n, NULL) : ReadFile(g_in, r->b, r->want, &r->n, NULL);
    r->err = r->ret ? 0 : GetLastError();
    InterlockedExchange(&r->done, 1);
    return 0;
}
static void rd_text(const Rd *r, char *out)
{
    DWORD i, n = r->wide ? r->n * 2 : r->n;
    if (!r->ret) { sprintf(out, "error%lu ", r->err); return; }
    out += sprintf(out, "%lu:", r->n);
    for (i = 0; i < n && i < 40; i += r->wide ? 2 : 1) out += r->wide ? sprintf(out, "%04X", *(const WORD *)(r->b + i)) : sprintf(out, "%02X", r->b[i]);
    strcpy(out, " ");
}
typedef struct { int kind; Rd r; INPUT_RECORD rec[8]; } Wr;
static DWORD WINAPI con_waiter(void *q)
{
    Wr *w = q;
    if (w->kind < 4) return con_reader(&w->r);
    if (w->kind == 4) w->r.ret = ReadConsoleInputW(g_in, w->rec, 8, &w->r.n);
    if (w->kind == 5) w->r.ret = ReadConsoleInputA(g_in, w->rec, 8, &w->r.n);
    if (w->kind == 6) w->r.ret = WaitForSingleObject(g_in, 5000) == 0;
    return 0;
}

/* ==== question 86 ==== */
enum { LN = ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT, NP = ENABLE_LINE_INPUT, EC = LN | ENABLE_ECHO_INPUT };
static void grp_con(int arg)
{
    static const WCHAR mix[] = L"\x00E9\xD83D\xDE00\x4E2D\x0061\r";
    static const struct { const char *n; UINT cp; int wide; const WCHAR *text; DWORD mode, size; int reads; } c[] = {
        { "utf8.mixed.line.ReadFile_1", 65001, 0, mix, LN, 1, 16 }, { "utf8.mixed.line.ReadFile_2", 65001, 0, mix, LN, 2, 10 }, { "utf8.mixed.line.ReadFile_3", 65001, 0, mix, LN, 3, 8 }, { "utf8.mixed.line.ReadFile_4", 65001, 0, mix, LN, 4, 6 }, { "utf8.mixed.line.ReadFile_64", 65001, 0, mix, LN, 64, 2 },
        { "utf8.mixed.raw.ReadFile_1", 65001, 0, mix, 0, 1, 16 }, { "utf8.mixed.raw.ReadFile_2", 65001, 0, mix, 0, 2, 10 }, { "utf8.mixed.raw.ReadFile_64", 65001, 0, mix, 0, 64, 2 },
        { "utf8.emoji_only.line.ReadFile_1", 65001, 0, L"\xD83D\xDE00\r", LN, 1, 8 }, { "utf8.emoji_only.line.ReadFile_3", 65001, 0, L"\xD83D\xDE00\r", LN, 3, 4 }, { "utf8.chinese.line.ReadFile_1", 65001, 0, L"\x4E2D\r", LN, 1, 7 }, { "utf8.chinese.line.ReadFile_2", 65001, 0, L"\x4E2D\r", LN, 2, 4 },
        { "cp437.mixed.line.ReadFile_1", 437, 0, mix, LN, 1, 10 }, { "mixed.line.ReadConsoleW_1", 65001, 1, mix, LN, 1, 9 }, { "mixed.raw.ReadConsoleW_1", 65001, 1, mix, 0, 1, 9 },
        { "ctrl_z.alone.ReadFile", 437, 0, L"\x1A\r", LN, 64, 2 }, { "ctrl_z.first.ReadFile", 437, 0, L"\x1A" L"abc\r", LN, 64, 2 }, { "ctrl_z.first.ReadFile_2", 437, 0, L"\x1A" L"abc\r", LN, 2, 4 }, { "ctrl_z.later.ReadFile", 437, 0, L"ab\x1A" L"c\r", LN, 64, 2 }, { "ctrl_z.second_line.ReadFile", 437, 0, L"ab\r\x1A\rcd\r", LN, 64, 4 },
        { "ctrl_z.first.not_processed.ReadFile", 437, 0, L"\x1A" L"abc\r", NP, 64, 2 }, { "ctrl_z.first.raw.ReadFile", 437, 0, L"\x1A" L"abc\r", 0, 64, 2 }, { "ctrl_z.first.ReadConsoleW", 437, 1, L"\x1A" L"abc\r", LN, 64, 2 }, { "ctrl_z.first.utf8.ReadFile", 65001, 0, L"\x1A" L"abc\r", LN, 64, 2 } };
    static const char *const wn[] = { "ReadConsoleW.line", "ReadFile.line", "ReadConsoleW.raw", "ReadFile.raw", "ReadConsoleInputW", "ReadConsoleInputA", "WaitForSingleObject" }, *const kn[] = { "key_a_and_enter", "key_a", "focus_event", "mouse_event", "shift_key", "key_up_only" };
    int i, k;
    (void)arg;
    INFO("start", "each read: count:bytes; 'waits' means that only a line 'z' typed after 300 ms ended it");
    con_open();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char log[900] = "";
        DWORD ev = 0;
        if (!CASE("%s", c[i].n)) continue;
        if (g_in == INVALID_HANDLE_VALUE) { SKIPROW("no_console"); continue; }
        FlushConsoleInputBuffer(g_in);
        CALL(SetConsoleCP(c[i].cp));
        SetConsoleMode(g_in, c[i].mode);
        con_type(c[i].text);
        for (k = 0; k < c[i].reads && strlen(log) < 700; k++) {
            Rd *r = calloc(1, sizeof *r);
            HANDLE t;
            r->wide = c[i].wide; r->want = c[i].size;
            t = CreateThread(NULL, 0, con_reader, r, 0, NULL);
            if (WaitForSingleObject(t, 300)) { strcat(log, "waits,then_"); con_type(L"z\r"); if (WaitForSingleObject(t, 500)) { strcat(log, "nothing "); break; } rd_text(r, log + strlen(log)); break; }
            CloseHandle(t);
            rd_text(r, log + strlen(log));
        }
        GetNumberOfConsoleInputEvents(g_in, &ev);
        ROW("reads=%sevents_left=%lu", log, ev);
        NEXT_PROCESS();
    }
    for (i = 0; i < 7; i++) for (k = 0; k < 6; k++) {       /* one thread waits, the other writes records */
        static Wr w;
        INPUT_RECORD r[4];
        DWORD n = 0, cnt = 1, ev = 0;
        ULONGLONG t0;
        HANDLE t;
        int woke, took;
        char log[300] = "";
        if (!CASE("waiting_in_%s.WriteConsoleInputW.%s", wn[i], kn[k])) continue;
        if (g_in == INVALID_HANDLE_VALUE) { SKIPROW("no_console"); continue; }
        FlushConsoleInputBuffer(g_in);
        SetConsoleMode(g_in, i < 2 ? LN : 0);
        memset(&w, 0, sizeof w); w.kind = i; w.r.wide = i == 0 || i == 2; w.r.want = 16;
        t = CreateThread(NULL, 0, con_waiter, &w, 0, NULL);
        Sleep(60);
        memset(r, 0, sizeof r);
        r[0].EventType = KEY_EVENT; r[0].Event.KeyEvent.bKeyDown = k != 5; r[0].Event.KeyEvent.wRepeatCount = 1; r[0].Event.KeyEvent.uChar.UnicodeChar = L'a'; r[0].Event.KeyEvent.wVirtualKeyCode = 'A';
        if (k == 0) { r[1] = r[0]; r[1].Event.KeyEvent.bKeyDown = FALSE; r[2] = r[0]; r[2].Event.KeyEvent.uChar.UnicodeChar = L'\r'; r[2].Event.KeyEvent.wVirtualKeyCode = VK_RETURN; r[3] = r[2]; r[3].Event.KeyEvent.bKeyDown = FALSE; cnt = 4; }
        if (k == 2) { r[0].EventType = FOCUS_EVENT; r[0].Event.FocusEvent.bSetFocus = TRUE; }
        if (k == 3) { memset(r, 0, sizeof r); r[0].EventType = MOUSE_EVENT; r[0].Event.MouseEvent.dwMousePosition.X = 1; r[0].Event.MouseEvent.dwEventFlags = MOUSE_MOVED; }
        if (k == 4) { r[0].Event.KeyEvent.uChar.UnicodeChar = 0; r[0].Event.KeyEvent.wVirtualKeyCode = VK_SHIFT; r[0].Event.KeyEvent.dwControlKeyState = SHIFT_PRESSED; }
        t0 = GetTickCount64();
        CALL(WriteConsoleInputW(g_in, r, cnt, &n));
        took = GetTickCount64() - t0 > 40;
        woke = WaitForSingleObject(t, 250) == 0;
        if (!woke) { con_type(L"z\r"); strcpy(log, WaitForSingleObject(t, 500) ? "nothing " : "after_z: "); }
        if (i < 4) rd_text(&w.r, log + strlen(log)); else sprintf(log + strlen(log), "ret=%d records=%lu type=%X char=%X down=%d ", w.r.ret, w.r.n, w.rec[0].EventType, w.rec[0].EventType == KEY_EVENT ? w.rec[0].Event.KeyEvent.uChar.UnicodeChar : 0, w.rec[0].EventType == KEY_EVENT ? w.rec[0].Event.KeyEvent.bKeyDown : 0);
        GetNumberOfConsoleInputEvents(g_in, &ev);
        ROW("written=%lu write_waited=%d reader_woke=%d reader: %sevents_left=%lu", n, took, woke, log, ev);
        NEXT_PROCESS();
    }
}

static const Group groups[] = {
    { "disk2_env", grp_env, 0, 0, 5000 },
    { "hives", grp_hives, 0, 0, 25000 },
    { "sections", grp_sections, 0, 0, 40000 },
    { "fullreg", grp_fullreg, 0, 0, 46000 },
    { "con", grp_con, 0, 0, 40000 },
};
int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "hv")) { int n; WCHAR **v = CommandLineToArgvW(GetCommandLineW(), &n); return hv_main(n, v); }
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440disk2");
}
