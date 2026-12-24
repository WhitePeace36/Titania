/* HKEY_USERS\.DEFAULT, the service accounts and hives loaded below HKEY_USERS belong to every process of the prefix and stay (RV-2,
 * REGSP-3); how files that are in use are loaded there (Windows 11 26100: sweep133 q1440.hives.*); opens with SYNCHRONIZE
 * (q1440.nowait.*); the descriptor of new parents (sweep190 q1440.kept.*); RegSaveKey under a name no file can have; a value for
 * which a 32-bit process has no room. No argument: all; "again": what the run before left. */
#include <windows.h>
#include <sddl.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CU HKEY_CURRENT_USER
#define LM HKEY_LOCAL_MACHINE
#define US HKEY_USERS
#define SUB "Software\\W1440Users"
static const char *const accounts[] = { ".DEFAULT", "S-1-5-19", "S-1-5-20" };

static LONG set(HKEY root, const char *sub, const char *n, DWORD v)
{
    HKEY k; LONG r = RegCreateKeyExA(root, sub, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    if (!r) { r = RegSetValueExA(k, n, 0, REG_DWORD, (const BYTE *)&v, 4); RegCloseKey(k); }
    return r;
}
static DWORD get(HKEY root, const char *sub, const char *n)
{
    DWORD v = 0, s = 4; LONG r = RegGetValueA(root, sub, n, RRF_RT_REG_DWORD, 0, &v, &s);
    return r ? 0xE0000000u + (DWORD)r : v;
}
static DWORD self(const char *step, const char *arg)
{
    char exe[MAX_PATH], cmd[700]; DWORD code = 99; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    GetModuleFileNameA(0, exe, sizeof exe); snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\"", exe, step, arg);
    fflush(stdout);
    if (!CreateProcessA(0, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi)) return 98;
    if (WaitForSingleObject(pi.hProcess, 15000)) TerminateProcess(pi.hProcess, 97);
    GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static void privileges(void)
{
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1 }; static const char *const n[] = { "SeBackupPrivilege", "SeRestorePrivilege" };
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    for (int i = 0; i < 2; i++) { LookupPrivilegeValueA(0, n[i], &tp.Privileges[0].Luid); AdjustTokenPrivileges(tok, 0, &tp, 0, 0, 0); }
    CloseHandle(tok);
}
static void path(char *out, int i, const char *sub) { snprintf(out, 200, "%s\\%s", accounts[i], sub); }

/* the other process: reads what the first one wrote, changes it */
static void other_accounts(void)
{
    char p[200];
    for (DWORD i = 0; i < 3; i++) {
        path(p, (int)i, SUB "\\Deep");
        CHECK(get(US, p, "First") == 10 + i, "%s: %lx", p, get(US, p, "First"));
        CHECK(!set(US, p, "Second", 20 + i), "%s", p);
        path(p, (int)i, SUB "\\Gone"); CHECK(!RegDeleteKeyA(US, p), "%s", p);
    }
    CHECK(get(US, "S-1-5-18\\" SUB "\\Deep", "First") == 10, "S-1-5-18 is .DEFAULT");
}
static void accounts_all(void)
{
    char p[200]; HKEY k[3]; HANDLE ev = CreateEventA(0, TRUE, FALSE, 0);
    for (DWORD i = 0; i < 3; i++) {
        path(p, (int)i, SUB "\\Deep"); CHECK(!set(US, p, "First", 10 + i), "%s", p);
        path(p, (int)i, SUB "\\Gone"); CHECK(!set(US, p, "v", 1), "%s", p);
        path(p, (int)i, SUB "\\Deep"); CHECK(!RegOpenKeyExA(US, p, 0, KEY_READ, &k[i]), "%s", p);
    }
    CHECK(!RegNotifyChangeKeyValue(k[1], FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE), "watch");
    CHECK(!self("accounts", ""), "the other process");
    CHECK(!WaitForSingleObject(ev, 5000), "a change of the other process is notified");
    for (DWORD i = 0; i < 3; i++) {
        CHECK(get(k[i], 0, "Second") == 20 + i, "%s: %lx", accounts[i], get(k[i], 0, "Second"));
        path(p, (int)i, SUB "\\Gone"); CHECK(get(US, p, "v") == 0xE0000002, "%s: %lx", p, get(US, p, "v"));
        RegCloseKey(k[i]);
    }
    CHECK(get(CU, SUB, "First") == 0xE0000002 && get(LM, "SECURITY\\Runtime\\Users\\.DEFAULT\\" SUB "\\Deep", "First") == 0xE0000005, "nowhere else");
    CloseHandle(ev);
}
static void again(void)
{
    char p[200];
    for (DWORD i = 0; i < 3; i++) {
        path(p, (int)i, SUB "\\Deep");
        CHECK(get(US, p, "First") == 10 + i && get(US, p, "Second") == 20 + i, "%s: %lx %lx", p, get(US, p, "First"), get(US, p, "Second"));
        path(p, (int)i, "Software\\Classes"); HKEY k; CHECK(!RegOpenKeyExA(US, p, 0, KEY_READ, &k), "%s", p); RegCloseKey(k);
        path(p, (int)i, SUB); CHECK(!RegDeleteTreeA(US, p), "%s", p);
    }
    CHECK(get(US, "W1440Hive", "Mine") == 7, "the hive that is still loaded: %lx", get(US, "W1440Hive", "Mine"));
    privileges(); CHECK(!RegUnLoadKeyA(US, "W1440Hive"), "unload");
}

#define LOADED(root, name, f, want) do { LONG r_ = RegLoadKeyA(root, name, f); CHECK(r_ == (want), "%s: %ld", f, r_); } while (0)
static void other_hive(const char *f)
{
    HKEY a; LONG r; LONG (WINAPI *rename_key)(HKEY, const WCHAR *, const WCHAR *);
    *(FARPROC *)&rename_key = GetProcAddress(GetModuleHandleA("advapi32"), "RegRenameKey");
    CHECK((r = rename_key(US, L"W1440Hive", L"W1440Renamed")) == 5, "the root of a hive this process did not load: %ld", r);   /* first: a write would list the hive here */
    CHECK(get(US, "W1440Hive\\Sub", "v") == 5 && !set(US, "W1440Hive\\Sub", "v", 6) && !set(US, "W1440Hive\\New", "v", 1), "%lx", get(US, "W1440Hive\\Sub", "v"));
    LOADED(US, "W1440Hive", f, 0); LOADED(US, "W1440Other", f, 32);
    CHECK((r = RegLoadAppKeyA(f, &a, KEY_READ, 0, 0)) == 32, "RegLoadAppKey: %ld", r);
}
static void other_unload(void) { LONG r; CHECK(!(r = RegUnLoadKeyA(US, "W1440Hive")), "%ld", r); }
static void hive(void)
{
    char f[MAX_PATH], g[MAX_PATH]; HKEY k, a; LONG r;
    GetTempPathA(200, f); strcpy(g, f); strcat(f, "w1440u.dat"); strcat(g, "w1440u2.dat"); DeleteFileA(f); DeleteFileA(g);
    RegUnLoadKeyA(US, "W1440Hive");
    set(CU, SUB "\\Sub", "v", 5);
    CHECK(!RegOpenKeyExA(CU, SUB, 0, KEY_READ, &k) && !RegSaveKeyA(k, f, 0) && !RegSaveKeyA(k, g, 0), "save");
    LOADED(US, "W1440Hive", f, 0);
    CHECK(!self("hive", f), "the other process");
    CHECK(get(US, "W1440Hive\\Sub", "v") == 6 && get(US, "W1440Hive\\New", "v") == 1, "what the other process wrote: %lx", get(US, "W1440Hive\\Sub", "v"));
    LOADED(US, "W1440Hive", f, 0); LOADED(US, "W1440Other", f, 32); LOADED(US, "W1440Hive", g, 5); LOADED(LM, "W1440Other", f, 32);
    CHECK(get(US, "W1440Hive\\Sub", "v") == 6, "still there");
    CHECK(!self("unload", ""), "unload from a second process");
    CHECK(get(US, "W1440Hive\\Sub", "v") == 0xE0000002, "%lx", get(US, "W1440Hive\\Sub", "v"));
    CHECK((r = RegUnLoadKeyA(US, "W1440Hive")) == 87, "unload twice: %ld", r);
    CHECK(!RegLoadAppKeyA(f, &a, KEY_READ, 0, 0) && get(a, "Sub", "v") == 6 && get(a, "New", "v") == 1, "the file has it");
    LOADED(US, "W1440Hive", f, 32); RegCloseKey(a);
    /* a missing file and an empty one: a new hive */
    DeleteFileA(f); LOADED(US, "W1440Hive", f, 0); CHECK(!set(US, "W1440Hive", "v", 3) && !RegUnLoadKeyA(US, "W1440Hive"), "a new hive");
    CloseHandle(CreateFileA(g, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0));
    LOADED(US, "W1440Hive", g, 0); CHECK(!RegUnLoadKeyA(US, "W1440Hive"), "an empty file");
    LOADED(US, "W1440Hive", f, 0); CHECK(get(US, "W1440Hive", "v") == 3 && !set(US, "W1440Hive", "Mine", 7), "stays loaded for the next run");
    /* a key that is there is no place for a hive: no file is made for it */
    GetTempPathA(200, g); strcat(g, "w1440u3.dat"); DeleteFileA(g);
    LOADED(US, ".DEFAULT", g, 2); CHECK(GetFileAttributesA(g) == INVALID_FILE_ATTRIBUTES, "%s was left behind", g);
    /* names no file can have */
    static const char *const bad[] = { "n<.txt", "f.txt:", "w*.dat" };
    for (int i = 0; i < 3; i++) {
        GetTempPathA(200, g); strcat(g, bad[i]);
        CHECK((r = RegSaveKeyA(k, g, 0)) == 123, "RegSaveKey %s: %ld", bad[i], r);
    }
    RegCloseKey(k); RegDeleteTreeA(CU, SUB);
}
static void rights(void)
{
    HKEY k = 0; HANDLE t = 0; LONG r; DWORD n = 0; char *s = 0; BYTE sd[400]; SECURITY_ATTRIBUTES sa = { sizeof sa, 0, FALSE };
    LONG (WINAPI *open)(HANDLE *, DWORD, OBJECT_ATTRIBUTES *); OBJECT_ATTRIBUTES oa; UNICODE_STRING u;
    *(FARPROC *)&open = GetProcAddress(GetModuleHandleA("ntdll"), "NtOpenKey");
    CHECK((r = RegOpenKeyExA(CU, "Software", 0, KEY_READ | SYNCHRONIZE, &k)) == 5, "RegOpenKeyEx: %ld", r);
    u.Buffer = (WCHAR *)L"\\Registry\\Machine\\Software"; u.Length = (USHORT)(lstrlenW(u.Buffer) * 2); u.MaximumLength = (USHORT)(u.Length + 2);
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, 0, 0);
    CHECK((r = open(&t, KEY_READ | SYNCHRONIZE, &oa)) == (LONG)0xC0000022, "NtOpenKey: %lx", r);
    static const DWORD sam[] = { KEY_READ | SYNCHRONIZE, KEY_ALL_ACCESS | STANDARD_RIGHTS_ALL };
    for (int i = 0; i < 2; i++) {   /* a key that is not there is not found */
        CHECK((r = RegOpenKeyExA(CU, SUB "\\None", 0, sam[i], &k)) == 2, "missing, %lx: %ld", sam[i], r);
        u.Buffer = (WCHAR *)L"\\Registry\\Machine\\Software\\W1440None"; u.Length = (USHORT)(lstrlenW(u.Buffer) * 2); u.MaximumLength = (USHORT)(u.Length + 2);
        CHECK((r = open(&t, sam[i], &oa)) == (LONG)0xC0000034, "missing, NtOpenKey %lx: %lx", sam[i], r);
        CHECK(!(r = RegOpenKeyExA(CU, 0, 0, sam[i], &k)), "HKEY_CURRENT_USER itself, %lx: %ld", sam[i], r);
        CHECK((r = RegCreateKeyExA(CU, "Software", 0, 0, 0, sam[i], 0, &k, 0)) == 5, "RegCreateKeyEx, existing, %lx: %ld", sam[i], r);
    }
    CHECK(!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | SYNCHRONIZE, &t) && GetLastError() == 5, "OpenProcessToken: %lu", GetLastError());
    CHECK(!(r = RegCreateKeyExA(CU, SUB "\\Sync", 0, 0, 0, KEY_READ | SYNCHRONIZE, 0, &k, 0)), "RegCreateKeyEx, new: %ld", r); RegCloseKey(k);
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;KA;;;WD)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, 0);
    CHECK(!RegCreateKeyExA(CU, SUB "\\Parent\\Key", 0, 0, 0, KEY_ALL_ACCESS, &sa, &k, 0), "create"); RegCloseKey(k);
    static const char *const both[] = { SUB "\\Parent", SUB "\\Parent\\Key" };
    for (int i = 0; i < 2; i++) {
        n = sizeof sd; s = 0;
        CHECK(!RegOpenKeyExA(CU, both[i], 0, READ_CONTROL, &k) && !RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, sd, &n) &&
              ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, 0) && !strcmp(s, "D:(A;;KA;;;WD)"), "%s: %s", both[i], s);
        LocalFree(s); RegCloseKey(k);
    }
    LocalFree(sa.lpSecurityDescriptor); RegDeleteTreeA(CU, SUB);
}
/* a value of 24 MB when no block of 16 MB is left */
static void no_room(void)
{
#ifndef _WIN64
    static void *block[4096]; int n = 0; HKEY k; LONG r;
    BYTE *data = VirtualAlloc(0, 24 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(data && !RegCreateKeyExA(CU, SUB, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0), "source");
    while (n < 4096 && (block[n] = VirtualAlloc(0, 16 << 20, MEM_RESERVE, PAGE_NOACCESS))) n++;
    r = RegSetValueExA(k, "Large", 0, REG_BINARY, data, 24 << 20);
    while (n) VirtualFree(block[--n], 0, MEM_RELEASE);
    CHECK(r == ERROR_NO_SYSTEM_RESOURCES, "%ld", r);
    CHECK(get(CU, SUB, "Large") == 0xE0000002 && !set(CU, SUB, "Small", 1) && get(CU, SUB, "Small") == 1, "nothing of it, and the next one is written");
    RegCloseKey(k); RegDeleteTreeA(CU, SUB);
#endif
}
int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "", *a = argc > 2 ? argv[2] : "";
    if (!strcmp(c, "accounts")) other_accounts();
    else if (!strcmp(c, "hive")) { privileges(); other_hive(a); }
    else if (!strcmp(c, "unload")) { privileges(); other_unload(); }
    else if (!strcmp(c, "room")) no_room();
    else if (!strcmp(c, "again")) again();
    else { privileges(); accounts_all(); hive(); rights(); CHECK(!self("room", ""), "a value there is no room for"); }
    if (fails || !*c || !strcmp(c, "again")) printf("REGISTRY USERS %s\n", fails ? "FAILED" : *c ? "AGAIN OK" : "OK");
    fflush(stdout);
    return fails ? 1 : 0;
}
