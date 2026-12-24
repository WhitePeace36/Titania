/* Registry changes that cannot be saved, or that another process's death or save used to lose. Run by tests/registry_save.sh, which prepares the disks and files between the steps.
 * Expected codes: 112 from RegSetValueEx (application hive) and RegSaveKeyEx (an empty file stays), 0 from RegFlushKey on a
 * full volume are recorded (Windows 11 26100); 112 from the other calls is inferred. */
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define KEY "Software\\TTSave"
#define BIG 60000
#define KEEPVAL "ValueWithALongNameThatStays"
#define KEEPKEY "KeyWithALongNameThatStays"
static BYTE big[600 * 1024];

static LONG set_dw(HKEY k, const char *n, DWORD v) { return RegSetValueExA(k, n, 0, REG_DWORD, (const BYTE *)&v, 4); }
static DWORD get_dw(HKEY k, const char *n)
{
    DWORD v = 0xBAD, l = 4, t = 0;
    LONG r = RegQueryValueExA(k, n, 0, &t, (BYTE *)&v, &l);
    return r ? 0xE0000000u | (DWORD)r : t == REG_DWORD ? v : 0xBAD;
}
static LONG has(HKEY k, const char *n) { return RegQueryValueExA(k, n, 0, 0, 0, 0); }
static HKEY open_k(HKEY root, const char *sub) { HKEY k = 0; return RegOpenKeyExA(root, sub, 0, KEY_ALL_ACCESS, &k) ? 0 : k; }
static HKEY create_k(HKEY root, const char *sub) { HKEY k = 0; return RegCreateKeyExA(root, sub, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0) ? 0 : k; }
static void deep_name(char *out)   /* 30 levels of 200 characters: its log record does not fit into the rest of a page */
{
    char *p = out + sprintf(out, KEY "\\Deep");
    for (int i = 0; i < 30; i++) { *p++ = '\\'; memset(p, 'a' + i % 26, 200); p += 200; }
    *p = 0;
}
static DWORD run(const char *args)
{
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(0, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (!CreateProcessA(exe, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi)) return 98;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static void privileges(void)
{
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1 };
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueA(0, "SeBackupPrivilege", &tp.Privileges[0].Luid); AdjustTokenPrivileges(tok, 0, &tp, 0, 0, 0);
    LookupPrivilegeValueA(0, "SeRestorePrivilege", &tp.Privileges[0].Luid); AdjustTokenPrivileges(tok, 0, &tp, 0, 0, 0);
    CloseHandle(tok);
}
/* the state every later step must find unchanged */
static void check_base(HKEY k)
{
    CHECK(get_dw(k, "Old") == 1, "%lx", get_dw(k, "Old"));
    char b[32] = ""; DWORD l = sizeof b, t = 0;
    CHECK(!RegQueryValueExA(k, "Keep", 0, &t, (BYTE *)b, &l) && t == REG_SZ && l == 5 && !strcmp(b, "keep"), "type %lu len %lu", t, l);
    HKEY s = open_k(k, "Sub");
    CHECK(s && get_dw(s, "Inner") == 7, "subkey"); RegCloseKey(s);
    CHECK(open_k(k, "Deep") == 0, "a key whose creation failed is there");
    CHECK(has(k, "Big") == ERROR_FILE_NOT_FOUND, "a value whose save failed is there");
}
static void prep(const char *dir)
{
    char f[MAX_PATH];
    HKEY k = create_k(HKEY_CURRENT_USER, KEY), s = create_k(k, "Sub"), l = create_k(HKEY_LOCAL_MACHINE, KEY), b, a;
    CHECK(!set_dw(k, "Old", 1) && !RegSetValueExA(k, "Keep", 0, REG_SZ, (const BYTE *)"keep", 5) && !set_dw(s, "Inner", 7) && !set_dw(l, "Old", 1), "prepare");
    s = create_k(k, KEEPKEY);
    CHECK(!set_dw(s, "Inner", 8) && !set_dw(k, KEEPVAL, 9), "prepare");
    b = create_k(HKEY_CURRENT_USER, "Software\\TTBig");
    CHECK(!RegSetValueExA(b, "Big", 0, REG_BINARY, big, BIG), "big");
    snprintf(f, sizeof f, "%s\\big.dat", dir); CHECK(!RegSaveKeyExA(b, f, 0, REG_LATEST_FORMAT), "save big");
    snprintf(f, sizeof f, "%s\\app.dat", dir); CHECK(!RegLoadAppKeyA(f, &a, KEY_ALL_ACCESS, 0, 0) && !set_dw(a, "Old", 1), "app hive"); RegCloseKey(a);
    snprintf(f, sizeof f, "%s\\load.dat", dir); CHECK(!RegSaveKeyExA(k, f, 0, REG_LATEST_FORMAT), "save load.dat");
}
static LONG WINAPI (*nt_set)(HKEY, const void *, ULONG, ULONG, const void *, ULONG);
/* the prefix and dir are on a full disk */
static void full(const char *dir)
{
    char f[MAX_PATH], deep[7000];
    HKEY k = open_k(HKEY_CURRENT_USER, KEY), l = open_k(HKEY_LOCAL_MACHINE, KEY), s = open_k(k, "Sub"), b = open_k(HKEY_CURRENT_USER, "Software\\TTBig"), h;
    LONG r;
    CHECK((r = RegSetValueExA(k, "Big", 0, REG_BINARY, big, BIG)) == 112, "HKCU new value: %ld", r);
    CHECK((r = RegSetValueExA(l, "Big", 0, REG_BINARY, big, BIG)) == 112, "HKLM new value: %ld", r);
    CHECK((r = RegSetValueExA(k, "Keep", 0, REG_BINARY, big, BIG)) == 112, "HKCU replaced value: %ld", r);
    struct { USHORT l, m; const WCHAR *b; } us = { 6, 8, L"Big" };
    CHECK((r = nt_set(k, &us, 0, REG_BINARY, big, BIG)) == (LONG)0xC000007F /* STATUS_DISK_FULL */, "NtSetValueKey: %lx", r);
    deep_name(deep);
    h = (HKEY)1;
    CHECK((r = RegCreateKeyExA(HKEY_CURRENT_USER, deep, 0, 0, 0, KEY_ALL_ACCESS, 0, &h, 0)) == 112 && !h, "RegCreateKeyEx: %ld", r);
    CHECK((r = RegCopyTreeA(b, 0, k)) == 112, "RegCopyTree: %ld", r);
    snprintf(f, sizeof f, "%s\\big.dat", dir);
    CHECK((r = RegRestoreKeyA(k, f, 0)) == 112, "RegRestoreKey: %ld", r);
    CHECK(get_dw(s, "Inner") == 7, "a handle below a key whose restore failed: %lx", get_dw(s, "Inner"));
    CHECK(get_dw(l, "Old") == 1 && has(l, "Big") == ERROR_FILE_NOT_FOUND, "HKLM key");
    check_base(k);
    CHECK((r = RegFlushKey(k)) == 0, "RegFlushKey: %ld", r);
    snprintf(f, sizeof f, "%s\\new.dat", dir);
    CHECK((r = RegSaveKeyExA(b, f, 0, REG_LATEST_FORMAT)) == 112, "RegSaveKeyEx: %ld", r);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    CHECK(GetFileAttributesExA(f, GetFileExInfoStandard, &fa) && !fa.nFileSizeLow, "RegSaveKeyEx leaves an empty file");
    snprintf(f, sizeof f, "%s\\app.dat", dir);
    CHECK(!RegLoadAppKeyA(f, &h, KEY_ALL_ACCESS, 0, 0), "app hive");
    CHECK((r = RegSetValueExA(h, "Old", 0, REG_BINARY, big, sizeof big)) == 112, "app hive value: %ld", r);
    CHECK(get_dw(h, "Old") == 1, "app hive value after the failure: %lx", get_dw(h, "Old"));
    RegCloseKey(h);
}
/* small values until the disk takes no more: exactly those reported as saved are there for the next process */
static int small_fill(void)
{
    HKEY k = open_k(HKEY_CURRENT_USER, KEY);
    char n[16]; int saved = 0, i;
    for (i = 0; i < 100; i++) {
        snprintf(n, sizeof n, "S%03d", i);
        LONG r = RegSetValueExA(k, n, 0, REG_BINARY, big, 200);
        if (!r) { CHECK(saved == i, "saved after a failure"); saved++; }
        else CHECK(r == 112, "small value %d: %ld", i, r);
    }
    CHECK(saved < 100, "the disk was not full");
    return saved;
}
/* the same for deletes, a new name and a new descriptor: first tiny values until not even one of those is taken; what follows
 * needs longer records */
static DWORD sd_size(HKEY k) { DWORD n = 0; RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, 0, &n); return n; }
static void kept(void)
{
    HKEY k = open_k(HKEY_CURRENT_USER, KEY), s = open_k(k, KEEPKEY);
    CHECK(get_dw(k, KEEPVAL) == 9, "the value whose delete failed: %lx", get_dw(k, KEEPVAL));
    CHECK(s && get_dw(s, "Inner") == 8, "the key whose delete and rename failed: %lx", get_dw(s, "Inner"));
    CHECK(!open_k(k, "ANewNameThatIsLongAsWell"), "the new name is there");
}
static void tiny(void)
{
    HKEY k = open_k(HKEY_CURRENT_USER, KEY), s = open_k(k, KEEPKEY);
    LONG r = 0; int i;
    for (i = 0; i < 300 && !r; i++) r = RegSetValueExA(k, "x", 0, REG_BINARY, (const BYTE *)&i, 1);   /* (other data each time: see grow) */
    CHECK(r == 112, "tiny values: %ld", r);
    CHECK((r = RegDeleteValueA(k, KEEPVAL)) == 112, "RegDeleteValue: %ld", r);
    CHECK((r = RegDeleteKeyA(k, KEEPKEY)) == 112, "RegDeleteKey: %ld", r);
    CHECK((r = RegDeleteTreeA(k, KEEPKEY)) == 112, "RegDeleteTree: %ld", r);
    LONG (WINAPI *ren)(HKEY, const WCHAR *, const WCHAR *);
    *(FARPROC *)&ren = GetProcAddress(GetModuleHandleA("advapi32"), "RegRenameKey");
    CHECK((r = ren(s, 0, L"ANewNameThatIsLongAsWell")) == 112, "RegRenameKey: %ld", r);
    PSECURITY_DESCRIPTOR sd = 0; DWORD n = sd_size(s);
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;KA;;;WD)(A;;KR;;;BU)(A;;KR;;;BG)(A;;KR;;;AN)(A;;KR;;;LS)(A;;KR;;;NS)(A;;KR;;;IU)", 1, &sd, 0), "sd");
    CHECK((r = RegSetKeySecurity(s, DACL_SECURITY_INFORMATION, sd)) == 112, "RegSetKeySecurity: %ld", r);
    PACL acl; BOOL there, def;
    GetSecurityDescriptorDacl(sd, &there, &acl, &def);
    CHECK((r = (LONG)SetSecurityInfo(s, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, 0, 0, acl, 0)) == 112, "SetSecurityInfo: %ld", r);
    CHECK((r = (LONG)SetNamedSecurityInfoA((char *)"CURRENT_USER\\" KEY "\\" KEEPKEY, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, 0, 0, acl, 0)) == 112, "SetNamedSecurityInfo: %ld", r);
    CHECK(sd_size(s) == n, "the descriptor after the failure: %lu, not %lu bytes", sd_size(s), n);
    CHECK(get_dw(s, "Inner") == 8, "a handle to the key: %lx", get_dw(s, "Inner"));
    kept();
}
static void small_check(int saved)
{
    HKEY k = open_k(HKEY_CURRENT_USER, KEY);
    char n[16];
    for (int i = 0; i < 100; i++) {
        snprintf(n, sizeof n, "S%03d", i);
        LONG r = has(k, n);
        CHECK(r == (i < saved ? 0 : ERROR_FILE_NOT_FOUND), "small value %d of %d: %ld", i, saved, r);
    }
    check_base(k);
}
static BOOL count_value(HKEY k, DWORD *n) { return !RegQueryInfoKeyA(k, 0, 0, 0, 0, 0, 0, n, 0, 0, 0, 0); }
/* below HKEY_USERS */
static void mount_full_users(const char *dir)
{
    char f[MAX_PATH]; LONG r; DWORD n = 0, m = 0;
    snprintf(f, sizeof f, "%s\\load.dat", dir);
    CHECK((r = RegLoadKeyA(HKEY_USERS, "TTLoad", f)) == 0, "load %ld", r);
    HKEY k = open_k(HKEY_USERS, "TTLoad"), b = create_k(HKEY_CURRENT_USER, "Software\\TTBig"), s = open_k(k, "Sub");
    CHECK(k && b && s && !RegSetValueExA(b, "Big", 0, REG_BINARY, big, BIG) && !set_dw(b, "Old", 77) && create_k(b, "Sub\\New"), "source");
    CHECK(count_value(k, &n), "values");
    CHECK((r = RegCopyTreeA(b, 0, k)) == 112, "RegCopyTree: %ld", r);
    CHECK(has(k, "Big") == ERROR_FILE_NOT_FOUND && get_dw(k, "Old") == 1 && !open_k(k, "Sub\\New"), "a failed copy stays: Big %ld Old %lx", has(k, "Big"), get_dw(k, "Old"));
    CHECK(count_value(k, &m) && m == n, "values: %lu, before %lu", m, n);
    CHECK(get_dw(s, "Inner") == 7, "a handle to a subkey: %lx", get_dw(s, "Inner"));
    CHECK((r = RegSetValueExA(k, "Big", 0, REG_BINARY, big, sizeof big)) == 112, "value: %ld", r);
    CHECK(has(k, "Big") == ERROR_FILE_NOT_FOUND, "a failed value stays");
    RegCloseKey(s); RegCloseKey(k);
    CHECK((r = RegUnLoadKeyA(HKEY_USERS, "TTLoad")) == 0, "unload %ld", r);
}
/* only the loaded hive's own file is on a full disk */
static void mount_full(const char *dir)
{
    char f[MAX_PATH]; LONG r;
    privileges();
    snprintf(f, sizeof f, "%s\\load.dat", dir);
    CHECK((r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", f)) == 0, "load %ld", r);
    HKEY k = open_k(HKEY_LOCAL_MACHINE, "TTLoad");
    CHECK((r = RegSetValueExA(k, "Big", 0, REG_BINARY, big, sizeof big)) == 112, "value in a loaded hive: %ld", r);
    CHECK(has(k, "Big") == ERROR_FILE_NOT_FOUND, "in this process");
    CHECK(run("no-big") == 0, "in another process");
    RegCloseKey(k);
    CHECK((r = RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad")) == 0, "unload %ld", r);
    mount_full_users(dir);
}
static void load_steps(const char *step, const char *dir)
{
    char f[MAX_PATH], o[MAX_PATH], n[MAX_PATH]; LONG r;
    privileges();
    snprintf(f, sizeof f, "%s\\load.dat", dir); snprintf(o, sizeof o, "%s\\old.dat", dir); snprintf(n, sizeof n, "%s\\big.dat", dir);
    if (!strcmp(step, "load")) CHECK((r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", f)) == 0, "load %ld", r);
    else if (!strcmp(step, "write")) CHECK((r = set_dw(open_k(HKEY_LOCAL_MACHINE, "TTLoad"), "Other", 5)) == 0, "write %ld", r);
    else if (!strcmp(step, "unload")) CHECK((r = RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad")) == 0, "unload by another process %ld", r);
    else if (!strcmp(step, "reload")) {
        HKEY k;
        CHECK((r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", f)) == 0, "load again %ld", r);
        k = open_k(HKEY_LOCAL_MACHINE, "TTLoad");
        CHECK(get_dw(k, "Other") == 5 && get_dw(k, "Old") == 1, "another process's change is in the file: %lx", get_dw(k, "Other"));
        /* a stream is no name for the old file (bug: the hive was a stream of the new file then) */
        char x[MAX_PATH + 2]; snprintf(x, sizeof x, "%s:x", n);
        CHECK(RegReplaceKeyA(HKEY_LOCAL_MACHINE, "TTLoad", n, x) != 0 && GetFileAttributesA(x) == INVALID_FILE_ATTRIBUTES, "replace, the old file as a stream");
        /* RegReplaceKey: later changes go on into the old file, the new one is what is loaded next */
        CHECK((r = RegReplaceKeyA(HKEY_LOCAL_MACHINE, "TTLoad", n, o)) == 0, "replace %ld", r);
        CHECK((r = set_dw(k, "Late", 6)) == 0, "write after replace %ld", r);
        RegCloseKey(k);
        CHECK((r = RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad")) == 0, "unload %ld", r);
        CHECK((r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", f)) == 0, "load the new file %ld", r);
        k = open_k(HKEY_LOCAL_MACHINE, "TTLoad");
        CHECK(!has(k, "Big") && has(k, "Late") && has(k, "Old"), "the new file's content: Big %ld Late %ld Old %ld", has(k, "Big"), has(k, "Late"), has(k, "Old"));
        RegCloseKey(k);
        RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad");
        CHECK((r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", o)) == 0, "load the old file %ld", r);
        k = open_k(HKEY_LOCAL_MACHINE, "TTLoad");
        CHECK(get_dw(k, "Late") == 6 && get_dw(k, "Other") == 5, "the old file's content");
        RegCloseKey(k);
        RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad");
    }
}
/* two processes with the same application hive */
static void app_share(const char *dir)
{
    char f[MAX_PATH], a[MAX_PATH + 32]; HKEY k; LONG r;
    snprintf(f, sizeof f, "%s\\share.dat", dir);
    CHECK((r = RegLoadAppKeyA(f, &k, KEY_ALL_ACCESS, 0, 0)) == 0, "load %ld", r);
    CHECK(!set_dw(k, "A", 1), "A");
    snprintf(a, sizeof a, "app-child \"%s\" B", f);
    CHECK(run(a) == 0, "child");
    CHECK(get_dw(k, "B") == 2, "the other process's value: %lx", get_dw(k, "B"));
    CHECK(!set_dw(k, "A", 3), "A again");
    RegCloseKey(k);
    CHECK((r = RegLoadAppKeyA(f, &k, KEY_READ, 0, 0)) == 0, "read-only load %ld", r);
    CHECK(get_dw(k, "A") == 3 && get_dw(k, "B") == 2, "after a change by each: A %lx B %lx", get_dw(k, "A"), get_dw(k, "B"));
    snprintf(a, sizeof a, "app-child \"%s\" C", f);
    CHECK(run(a) == 0, "child");
    RegCloseKey(k);   /* the close of a handle that changed nothing writes nothing */
    CHECK((r = RegLoadAppKeyA(f, &k, KEY_READ, 0, 0)) == 0, "load %ld", r);
    CHECK(get_dw(k, "A") == 3 && get_dw(k, "B") == 2 && get_dw(k, "C") == 2, "after a close: A %lx B %lx C %lx", get_dw(k, "A"), get_dw(k, "B"), get_dw(k, "C"));
    RegCloseKey(k);
}
/* over 1 MB of log: a compaction. Other data each time: a value set to what it is changes nothing (Win11 26100, q1440.lists.registry_write_time_of_the_parent.set_same_value) */
static LONG grow(HKEY k) { LONG r = 0; const BYTE was = big[0]; for (int i = 0; i < 30 && !r; i++) { big[0] ^= 1; r = RegSetValueExA(k, "Grow", 0, REG_BINARY, big, BIG); } big[0] = was; return r; }
/* carries out the commands on its standard input, one per line, answering "<command> <result>"; ends without a compaction */
static void serve(void)
{
    char line[600], c[16], a[560]; HKEY k, app = 0, watched = 0; HANDLE ev = 0; LONG r;
    privileges();
    puts("ready"); fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        a[0] = 0;
        if (sscanf(line, "%15s %559[^\r\n]", c, a) < 1) continue;
        /* u: HKCU's test key, m: HKLM's, l: the hive loaded as HKLM\TTLoad, x: as HKU\TTX, b: HKCU's big key, a: the application hive */
        k = c[1] == 'a' ? app : c[1] == 'l' ? open_k(HKEY_LOCAL_MACHINE, "TTLoad") : c[1] == 'x' ? open_k(HKEY_USERS, "TTX") : c[1] == 'b' ? open_k(HKEY_CURRENT_USER, "Software\\TTBig") : open_k(c[1] == 'm' ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER, KEY);
        if (*c == 's' || *c == 't') r = set_dw(k, a, *c == 's' ? 1 : 2);
        else if (*c == 'n') { WCHAR n[8] = { a[0] }; struct { USHORT l, m; const WCHAR *b; } us = { 2, 4, n }; r = nt_set(k, &us, 0, REG_BINARY, big, 4); }
        else if (*c == 'g') r = (LONG)get_dw(k, a);
        else if (*c == 'v') { HKEY v = 0; r = RegCreateKeyExA(k, "Vol", 0, 0, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, 0, &v, 0); if (!r) r = set_dw(v, "V", 1); RegCloseKey(v); }
        else if (*c == 'd') r = RegDeleteKeyA(k, a);
        else if (*c == 'F') r = RegFlushKey(k);
        else if (*c == 'G') r = grow(k);
        else if (*c == 'S') {   /* NtSaveKey */
            LONG (WINAPI *nt_save)(HANDLE, HANDLE);
            HANDLE f = CreateFileA(a, GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
            *(FARPROC *)&nt_save = GetProcAddress(GetModuleHandleA("ntdll"), "NtSaveKey");
            r = nt_save(k, f); CloseHandle(f);
        }
        else if (*c == 'W') { ev = CreateEventA(0, 1, 0, 0); watched = open_k(HKEY_CURRENT_USER, KEY); r = RegNotifyChangeKeyValue(watched, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE); }
        else if (*c == 'w') r = (LONG)WaitForSingleObject(ev, 15000);   /* another process's change, without a registry call of this one */
        else if (*c == 'q') {   /* 500 queries: 0, or the ms of processor time when it is more than 1 s */
            FILETIME t, u0, s0, u1, s1;
            GetProcessTimes(GetCurrentProcess(), &t, &t, &s0, &u0);
            for (int i = 0; i < 500; i++) has(k, a);
            GetProcessTimes(GetCurrentProcess(), &t, &t, &s1, &u1);
            r = (LONG)((u1.dwLowDateTime - u0.dwLowDateTime + (s1.dwLowDateTime - s0.dwLowDateTime)) / 10000);
            if (r <= 1000) r = 0;
        }
        else if (*c == 'N') {   /* NtLoadKey */
            LONG (WINAPI *nt_load)(OBJECT_ATTRIBUTES *, OBJECT_ATTRIBUTES *);
            WCHAR f[600] = L"\\??\\"; UNICODE_STRING kn, fn; OBJECT_ATTRIBUTES ko, fo;
            *(FARPROC *)&nt_load = GetProcAddress(GetModuleHandleA("ntdll"), "NtLoadKey");
            for (int i = 0; i < 590 && a[i]; i++) f[4 + i] = a[i] == '/' ? '\\' : a[i];
            kn.Buffer = (WCHAR *)L"\\Registry\\Machine\\TTNt"; kn.Length = lstrlenW(kn.Buffer) * 2; kn.MaximumLength = kn.Length + 2;
            fn.Buffer = f; fn.Length = lstrlenW(f) * 2; fn.MaximumLength = fn.Length + 2;
            InitializeObjectAttributes(&ko, &kn, OBJ_CASE_INSENSITIVE, 0, 0); InitializeObjectAttributes(&fo, &fn, OBJ_CASE_INSENSITIVE, 0, 0);
            r = nt_load(&ko, &fo);
        }
        else if (*c == 'C') { HKEY b = open_k(HKEY_CURRENT_USER, "Software\\TTBig"); r = RegCopyTreeA(b, 0, k); RegCloseKey(b); }
        else if (*c == 'X') r = RegLoadKeyA(HKEY_USERS, "TTX", a);
        else if (*c == 'L') r = RegLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad", a);
        else if (*c == 'R') r = RegRestoreKeyA(k, a, 0);
        else if (*c == 'A') r = RegLoadAppKeyA(a, &app, KEY_ALL_ACCESS, 0, 0);
        else if (*c == 'U') { RegCloseKey(k); k = 0; r = RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TTLoad"); }
        else break;
        if (k && k != app) RegCloseKey(k);
        printf("%s%s%s %lx\n", c, *a ? " " : "", a, r); fflush(stdout);
    }
    TerminateProcess(GetCurrentProcess(), 0);
}
/* what only the log of a compaction carries over: volatile keys and which hives are loaded */
static void check_volatile(void)
{
    HKEY u = open_k(HKEY_CURRENT_USER, KEY "\\Vol"), m = open_k(HKEY_LOCAL_MACHINE, KEY "\\Vol"), l = open_k(HKEY_LOCAL_MACHINE, "TTLoad");
    CHECK(u && get_dw(u, "V") == 1, "HKCU's volatile key");
    CHECK(m && get_dw(m, "V") == 1, "HKLM's volatile key");
    CHECK(l && get_dw(l, "Old") == 1, "the loaded hive");
}
static int done(const char *what)
{
    printf(fails ? "%s FAILED\n" : "%s OK\n", what);
    fflush(stdout);
    return fails ? 1 : 0;
}
int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "", *a = argc > 2 ? argv[2] : "";
    memset(big, 0x5A, sizeof big);
    *(FARPROC *)&nt_set = GetProcAddress(GetModuleHandleA("ntdll"), "NtSetValueKey");
    if (!strcmp(c, "prep")) { privileges(); prep(a); }
    else if (!strcmp(c, "full")) { privileges(); full(a); }
    else if (!strcmp(c, "small")) { int n = small_fill(); printf("saved %d\n", n); }
    else if (!strcmp(c, "tiny")) tiny();
    else if (!strcmp(c, "kept")) kept();
    else if (!strcmp(c, "small-check")) small_check(atoi(a));
    else if (!strcmp(c, "free")) {   /* there is room again */
        HKEY k = open_k(HKEY_CURRENT_USER, KEY);
        CHECK(!RegSetValueExA(k, "Big2", 0, REG_BINARY, big, BIG), "a value when there is room again");
        CHECK(run("big2") == 0, "another process reads it");
    }
    else if (!strcmp(c, "big2")) { DWORD l = 0; CHECK(!RegQueryValueExA(open_k(HKEY_CURRENT_USER, KEY), "Big2", 0, 0, 0, &l) && l == BIG, "len %lu", l); }
    else if (!strcmp(c, "no-big")) { HKEY k = open_k(HKEY_LOCAL_MACHINE, "TTLoad"); CHECK(k && has(k, "Big") == ERROR_FILE_NOT_FOUND, "Big %ld", has(k, "Big")); }
    else if (!strcmp(c, "base")) check_base(open_k(HKEY_CURRENT_USER, KEY));
    else if (!strcmp(c, "set")) { LONG r = set_dw(open_k(HKEY_CURRENT_USER, KEY), a, 1); CHECK(r == (argc > 3 ? atol(argv[3]) : 0), "set %ld", r); }
    else if (!strcmp(c, "get")) CHECK(get_dw(open_k(HKEY_CURRENT_USER, KEY), a) == 1, "%s: %lx", a, get_dw(open_k(HKEY_CURRENT_USER, KEY), a));
    else if (!strcmp(c, "unread")) {   /* what is in the files is unknown: nothing may be written */
        HKEY h = 0; LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, KEY, 0, 0, 0, KEY_ALL_ACCESS, 0, &h, 0);
        CHECK(r == ERROR_ACCESS_DENIED && !h, "RegCreateKeyEx %ld", r);
    }
    else if (!strcmp(c, "hold")) {   /* writes, waits for a line, writes */
        HKEY k = open_k(HKEY_CURRENT_USER, KEY);
        CHECK(!set_dw(k, "Before", 1), "Before");
        puts("ready"); fflush(stdout);
        getchar();
        CHECK(!set_dw(k, "After", 1), "After");
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), fails ? 1 : 0);   /* no compaction at exit */
    }
    else if (!strcmp(c, "serve")) serve();
    else if (!strcmp(c, "volatile")) check_volatile();
    else if (!strcmp(c, "grow")) { HKEY k = open_k(*a == 'm' ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER, KEY); grow(k); }
    else if (!strcmp(c, "mount-full")) mount_full(a);
    else if (!strcmp(c, "load") || !strcmp(c, "write") || !strcmp(c, "unload") || !strcmp(c, "reload")) load_steps(c, a);
    else if (!strcmp(c, "app-share")) app_share(a);
    else if (!strcmp(c, "app-child")) { HKEY k; CHECK(!RegLoadAppKeyA(a, &k, KEY_ALL_ACCESS, 0, 0) && !set_dw(k, argv[3], 2), "child"); }
    else CHECK(0, "unknown step '%s'", c);
    return done(c);
}
