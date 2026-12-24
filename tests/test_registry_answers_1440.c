/* Registry answers recorded on Windows 11 26100 (win-26100-q1440): which writes are notified (RGA-3, sweep414 q1440.notify.*), what an
 * APC of NtNotifyChangeKey gets and when (THE-2, sweep404 q1440.notify.*), one hive file under two names (RGA-2, sweep410 q1440.hive.*),
 * what RegLoadKey refuses (RG-4, sweep133 q1440.hives.load.*), a new key with a NULL SACL (SD-209, sweep190 q1440.kept.*), RegSaveKey
 * onto NUL (RGA-1, sweep208). And Titania's own: NtRestoreKey without a temp folder (RG-5), an end that has nothing for the hive file
 * does not write it (REGSP-1), keys a new hive file brings are complete (STF-6).
 * First argument: the prefix as a Windows path. */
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
#define SUB "Software\\W1440Answers"
static const char *prefix = "";

static LONG put(HKEY root, const char *sub, const char *n, DWORD type, DWORD v, DWORD opt)
{
    HKEY k; LONG r = RegCreateKeyExA(root, sub, 0, 0, opt, KEY_ALL_ACCESS, 0, &k, 0);
    if (!r) { r = RegSetValueExA(k, n, 0, type, (const BYTE *)&v, 4); RegCloseKey(k); }
    return r;
}
static DWORD get(HKEY root, const char *sub, const char *n)
{
    DWORD v = 0, s = 4; LONG r = RegGetValueA(root, sub, n, RRF_RT_ANY, 0, &v, &s);
    return r ? 0xE0000000u + (DWORD)r : v;
}
static DWORD self(const char *step, const char *a, const char *b, DWORD type, DWORD v)
{
    char exe[MAX_PATH], cmd[900]; DWORD code = 99; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    GetModuleFileNameA(0, exe, sizeof exe); snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\" \"%s\" %lu %lu", exe, step, a, b, type, v);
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

/* ---- RGA-3: q1440.notify.LAST_SET.<same_process|another_process>.* */
static DWORD WINAPI wait_change(void *k) { return (DWORD)RegNotifyChangeKeyValue((HKEY)k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, 0, FALSE); }
static ULONGLONG key_time(HKEY k) { FILETIME t = { 0 }; RegQueryInfoKeyA(k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &t); return (ULONGLONG)t.dwHighDateTime << 32 | t.dwLowDateTime; }
static void notified(void)
{
    static const struct { const char *what, *name; DWORD type, v; int told; } c[] = {
        { "same_data", "v", REG_DWORD, 1, 0 }, { "other_case_of_the_name_same_data", "V", REG_DWORD, 1, 0 }, { "default_value_same_data", "", REG_DWORD, 5, 0 },
        { "same_data_other_type", "v", REG_BINARY, 1, 1 }, { "other_data", "v", REG_BINARY, 2, 1 }, { "new_value", "new", REG_DWORD, 1, 1 } };
    HANDLE ev = CreateEventA(0, TRUE, FALSE, 0);
    for (int other = 0; other < 2; other++) {
        HKEY k; LONG r; RegDeleteTreeA(CU, SUB "\\N");
        CHECK(!put(CU, SUB "\\N", "v", REG_DWORD, 1, 0) && !put(CU, SUB "\\N", "", REG_DWORD, 5, 0) && !RegOpenKeyExA(CU, SUB "\\N", 0, KEY_ALL_ACCESS, &k), "setup");
        CHECK(!RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE), "watch");
        for (int i = 0; i < 6; i++) {
            r = other ? (LONG)self("set", SUB "\\N", c[i].name, c[i].type, c[i].v) : RegSetValueExA(k, c[i].name, 0, c[i].type, (const BYTE *)&c[i].v, 4);
            CHECK(!r && get(k, 0, c[i].name) == c[i].v, "%s %ld", c[i].what, r);   /* (the read takes over what the other process wrote) */
            const int told = WaitForSingleObject(ev, c[i].told ? 5000 : 0) == 0;
            CHECK(told == c[i].told, "%s.%s", other ? "another_process" : "same_process", c[i].what);
            if (told) CHECK(!RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE), "watch");
        }
        CHECK(RegDeleteValueA(k, "missing") == 2 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "delete_a_missing_value");
        CHECK(!RegDeleteValueA(k, "new") && !WaitForSingleObject(ev, 0), "delete_a_value");
        /* sweep145, q1440.lists.registry_write_time_of_the_parent.set_same_value, .set_value */
        const ULONGLONG was = key_time(k); Sleep(20);
        r = other ? (LONG)self("set", SUB "\\N", "", REG_DWORD, 5) : RegSetValueExA(k, 0, 0, REG_DWORD, (const BYTE *)&(DWORD){ 5 }, 4);
        CHECK(!r && was && get(k, 0, 0) == 5 && key_time(k) == was, "%d: the key's time stays", other);
        r = other ? (LONG)self("set", SUB "\\N", "", REG_DWORD, 6) : RegSetValueExA(k, 0, 0, REG_DWORD, (const BYTE *)&(DWORD){ 6 }, 4);
        CHECK(!r && get(k, 0, 0) == 6 && key_time(k) > was, "%d: the key's time moves", other);
        RegCloseKey(k);
    }
    /* not recorded: a call that waits returns also for the same data (RGR-3) */
    { HKEY k; CHECK(!RegOpenKeyExA(CU, SUB "\\N", 0, KEY_ALL_ACCESS, &k), "open"); HANDLE t = CreateThread(0, 0, wait_change, k, 0, 0); int n = 0;
      while (n < 300 && WaitForSingleObject(t, 5)) { n++; put(CU, SUB "\\N", "", REG_DWORD, 6, 0); }
      CHECK(n < 300, "a call that waits"); if (n == 300) put(CU, SUB "\\N", "", REG_DWORD, 7, 0);
      CHECK(!WaitForSingleObject(t, 5000), "its end"); CloseHandle(t); RegCloseKey(k); }
    CloseHandle(ev);
}

/* ---- THE-2: q1440.notify.NtNotifyChange*Key*.<plain|thread_agnostic>.<nothing|APC|event|event_and_APC>.* */
static LONG (WINAPI *nt_notify)(HANDLE, HANDLE, void *, void *, void *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
static LONG (WINAPI *nt_notify2)(HANDLE, ULONG, void *, HANDLE, void *, void *, void *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
static struct { LONG_PTR st; ULONG_PTR info; } io;
static int apcs; static LONG apc_st;
static HANDLE ev_w; static HKEY key_w; static int mode_w, agn_w, multi_w; static LONG st_w;
static void WINAPI apc(void *ctx, void *b, ULONG r) { (void)r; apcs++; apc_st = (LONG)io.st; CHECK(ctx == (void *)77 && b == (void *)&io, "arguments %p %p", ctx, b); }
static LONG watch(void)
{
    void *a = mode_w & 1 ? (void *)apc : 0; HANDLE e = mode_w & 2 ? ev_w : 0; const ULONG f = REG_NOTIFY_CHANGE_LAST_SET | (agn_w ? REG_NOTIFY_THREAD_AGNOSTIC : 0);
    return multi_w ? nt_notify2(key_w, 0, 0, e, a, (void *)77, &io, f, FALSE, 0, 0, TRUE) : nt_notify(key_w, e, a, (void *)77, &io, f, FALSE, 0, 0, TRUE);
}
static DWORD WINAPI watch_thread(void *p) { st_w = watch(); if (p) put(CU, SUB "\\A", "v", REG_DWORD, GetTickCount() | 1, 0); return 0; }
#define STATE(what, s, e, n) CHECK((ULONG)io.st == (ULONG)(s) && io.info == (ULONG_PTR)((s) == 0x55555555 ? 0x77 : 0) && !WaitForSingleObject(ev_w, 0) == (e) && apcs == (n), \
    "%s.%s.%d.%d %s: %lx/%lx event %d APC %d", multi_w ? "Multiple" : "Key", agn_w ? "agnostic" : "plain", mode_w, how, what, (LONG)io.st, (ULONG)io.info, !WaitForSingleObject(ev_w, 0), apcs)
static void apc_rows(void)
{
    static const char *const end[] = { "same_thread", "the_thread_ends", "key_closed" };
    *(FARPROC *)&nt_notify = GetProcAddress(GetModuleHandleA("ntdll"), "NtNotifyChangeKey");
    *(FARPROC *)&nt_notify2 = GetProcAddress(GetModuleHandleA("ntdll"), "NtNotifyChangeMultipleKeys");
    ev_w = CreateEventA(0, TRUE, FALSE, 0);
    for (multi_w = 0; multi_w < 2; multi_w++) for (agn_w = 0; agn_w < 2; agn_w++) for (mode_w = 0; mode_w < 4; mode_w++) for (int how = 0; how < 3; how++) {
        const int ev = mode_w >> 1, an = mode_w & 1; HKEY k; static DWORD v = 100;
        CHECK(!RegCreateKeyExA(CU, SUB "\\A", 0, 0, 0, KEY_ALL_ACCESS, 0, &key_w, 0) && !RegOpenKeyExA(CU, SUB "\\A", 0, KEY_ALL_ACCESS, &k), "%s", end[how]);
        io.st = 0x55555555; io.info = 0x77; apcs = 0; ResetEvent(ev_w); v++;
        if (how == 1) { HANDLE t = CreateThread(0, 0, watch_thread, 0, 0, 0); WaitForSingleObject(t, INFINITE); CloseHandle(t); } else st_w = watch();
        CHECK((ULONG)st_w == (agn_w && mode_w != 2 ? 0xC000000D : 0x103), "%d.%d.%d.%s: %lx", multi_w, agn_w, mode_w, end[how], st_w);
        const int armed = !agn_w || mode_w == 2, gone = armed && how == 1 && !agn_w, fired = armed && !gone;
        const LONG first = agn_w ? 0x55555555 : how == 1 ? 0x10B : 0x103, last = agn_w ? 0x55555555 : how ? 0x10B : 0x10C;
        SleepEx(0, TRUE); STATE("at once", first, gone && ev, 0);
        if (how == 2) RegCloseKey(key_w); else RegSetValueExA(k, "v", 0, REG_DWORD, (const BYTE *)&v, 4);
        STATE("changed", an && fired ? first : last, ev && armed && !(an && fired), 0);
        SleepEx(0, TRUE); STATE("alertable wait", last, ev && armed, an && fired);
        if (an && fired) CHECK(apc_st == last, "status in the APC %lx", apc_st);
        if (how != 2) RegCloseKey(key_w);
        RegCloseKey(k);
    }
    /* not recorded: the thread ends with the APC still queued; who waits for the event is not left there */
    { int how = 3; multi_w = agn_w = 0; mode_w = 3; apcs = 0; ResetEvent(ev_w); CHECK(!RegOpenKeyExA(CU, SUB "\\A", 0, KEY_ALL_ACCESS, &key_w), "open");
      HANDLE t = CreateThread(0, 0, watch_thread, (void *)1, 0, 0); WaitForSingleObject(t, INFINITE); CloseHandle(t);
      CHECK(!WaitForSingleObject(ev_w, 5000) && (LONG)io.st != 0x103 && !apcs, "%d: %lx, %d APCs", how, (LONG)io.st, apcs); RegCloseKey(key_w); }
    CloseHandle(ev_w);
}

/* ---- RGA-2, RG-4: hive files */
static char hv[4][MAX_PATH];   /* a hive; a copy of it; a hard link to it; a text file */
static LONG load(HKEY root, const char *name, int f) { return RegLoadKeyA(root, name, hv[f]); }
static LONG load_app(int f) { HKEY k; LONG r = RegLoadAppKeyA(hv[f], &k, KEY_ALL_ACCESS, 0, 0); if (!r) RegCloseKey(k); return r; }
static void save_hive(void)
{
    HKEY k;
    for (int i = 0; i < 3; i++) DeleteFileA(hv[i]);
    CHECK(!put(CU, SUB "\\H\\Sub", "first", REG_DWORD, 1, 0) && !RegOpenKeyExA(CU, SUB "\\H", 0, KEY_READ, &k) && !RegSaveKeyA(k, hv[0], 0), "save"); RegCloseKey(k);
    CHECK(CopyFileA(hv[0], hv[1], TRUE) && CreateHardLinkA(hv[2], hv[0], 0), "files %lu", GetLastError());
}
static void hives(void)
{
    char dir[MAX_PATH]; HKEY k, a; LONG r; static const char *const n[] = { "h.dat", "copy.dat", "link.dat", "text.dat" };
    GetTempPathA(200, dir);
    for (int i = 0; i < 4; i++) snprintf(hv[i], MAX_PATH, "%sw1440answers_%s", dir, n[i]);
    static const char *const names[] = { "W1440A", "W1440B" }; HKEY const roots[] = { LM, US };
    for (int i = 0; i < 4; i++) RegUnLoadKeyA(roots[i & 1], names[i >> 1]);
    for (int i = 0; i < 4; i++) {   /* HKLM_and_HKLM, HKU_and_HKLM, HKLM_and_HKU, HKU_and_HKU */
        HKEY one = roots[i & 1], two = roots[i >> 1];
        save_hive();
        CHECK(!load(one, "W1440A", 0), "%d", i); CHECK((r = load(two, "W1440B", 0)) == 32, "%d: another name %ld", i, r);
        CHECK((r = load(two, "W1440B", 2)) == 32, "%d: a hard link %ld", i, r); CHECK((r = load_app(0)) == 32, "%d: RegLoadAppKey %ld", i, r);
        CHECK(self("load", hv[0], two == LM ? "m" : "u", 0, 0) == 32, "%d: another process", i);
        CHECK((r = load(one, "W1440A", 0)) == 0, "%d: the same name %ld", i, r);
        CHECK((r = load(two, "W1440B", 1)) == 0 && get(two, "W1440B\\Sub", "first") == 1, "%d: a copy %ld", i, r); CHECK(!RegUnLoadKeyA(two, "W1440B"), "unload");
        CHECK(!put(one, "W1440A\\Sub", "from_a", REG_DWORD, 2, 0) && get(one, "W1440A\\Sub", "first") == 1 && !RegUnLoadKeyA(one, "W1440A"), "%d", i);
        CHECK(!load(LM, "W1440B", 0) && get(LM, "W1440B\\Sub", "first") == 1 && get(LM, "W1440B\\Sub", "from_a") == 2 && !RegUnLoadKeyA(LM, "W1440B"), "%d: the file has all", i);
    }
    save_hive();
    CHECK(!RegLoadAppKeyA(hv[0], &a, KEY_ALL_ACCESS, 0, 0) && (r = load(LM, "W1440B", 0)) == 32, "RegLoadAppKey_and_HKLM %ld", r); RegCloseKey(a);
    { HANDLE f = CreateFileA(hv[3], GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); DWORD w; WriteFile(f, "; for 16-bit app support\r\n[fonts]\r\n", 35, &w, 0); CloseHandle(f); }
    CHECK((r = load(US, "W1440A", 3)) == 1016, "text_file %ld", r); CHECK((r = load(US, "W1440A\\x", 0)) == 2, "bad_name.backslash %ld", r);
    CHECK(!RegOpenKeyExA(CU, "Software", 0, KEY_ALL_ACCESS, &k) && (r = load(k, "W1440A", 0)) == 5, "root_is_a_subkey %ld", r); RegCloseKey(k);
    CHECK((r = load((HKEY)0x1234, "W1440A", 0)) == 87 && (r = load(CU, "W1440A", 0)) == 87, "no such root %ld", r);

    /* RGA-1: q1440.nul.RegSaveKeyW.* */
    char nul[MAX_PATH]; snprintf(nul, sizeof nul, "%sNUL", dir);
    CHECK(!RegOpenKeyExA(CU, SUB "\\H", 0, KEY_READ, &k), "open"); CHECK((r = RegSaveKeyA(k, nul, 0)) == 1, "NUL %ld", r);
    snprintf(nul, sizeof nul, "%snul.txt", dir); DeleteFileA(nul); CHECK(!(r = RegSaveKeyA(k, nul, 0)) && GetFileAttributesA(nul) != INVALID_FILE_ATTRIBUTES, "nul.txt %ld", r); DeleteFileA(nul);
    RegCloseKey(k);

    /* RG-5: the hive is read from the handle, no temp folder is needed */
    LONG (WINAPI *restore)(HANDLE, HANDLE, ULONG); *(FARPROC *)&restore = GetProcAddress(GetModuleHandleA("ntdll"), "NtRestoreKey");
    CHECK(!RegCreateKeyExA(CU, SUB "\\R", 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0) && !put(k, "Old", "v", REG_DWORD, 1, 0), "create");
    HANDLE f = CreateFileA(hv[0], GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0), t = CreateFileA(hv[3], GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    /* a file that cannot be read to its end is no shorter hive: the key stays as it is. (A text hive of an older Titania; the binary ones have their length in them) */
    FILE *w = fopen(nul, "wb"); fprintf(w, "TITANIA REGISTRY 1 1\n\n[]\n"); for (int i = 0; i < 6000; i++) fprintf(w, "\"v%d\"=dword:00000001\n", i); CHECK(!fclose(w), "a text hive");
    CHECK(!RegSetValueExA(k, "z", 0, REG_DWORD, (const BYTE *)&(DWORD){ 3 }, 4), "z");
    HANDLE h = CreateFileA(nul, GENERIC_READ, 7, 0, OPEN_EXISTING, 0, 0), lock = CreateFileA(nul, GENERIC_READ | GENERIC_WRITE, 7, 0, OPEN_EXISTING, 0, 0);
    CHECK(LockFile(lock, 70000, 0, 1000, 0), "LockFile"); r = restore(k, h, 0);
    CHECK(r && get(k, 0, "z") == 3 && get(k, "Old", "v") == 1, "half a file: %lx, %lx", r, get(k, 0, "z"));
    UnlockFile(lock, 70000, 0, 1000, 0); r = restore(k, h, 0);
    CHECK(!r && get(k, 0, "v5999") == 1 && get(k, 0, "z") == 0xE0000002, "the whole file: %lx, %lx", r, get(k, 0, "v5999"));
    CHECK(!put(k, "Old", "v", REG_DWORD, 1, 0), "create"); CloseHandle(lock); CloseHandle(h); DeleteFileA(nul);
    SetEnvironmentVariableA("TMP", "C:\\no such folder"); SetEnvironmentVariableA("TEMP", "C:\\no such folder");
    CHECK((ULONG)(r = restore(k, t, 0)) != 0 && get(k, "Old", "v") == 1, "a text file %lx", r);
    CHECK((r = restore(k, f, 0)) == 0 && get(k, "Sub", "first") == 1 && get(k, "Old", "v") == 0xE0000002, "NtRestoreKey %lx", r);
    CloseHandle(f); CloseHandle(t); RegCloseKey(k);
    for (int i = 0; i < 4; i++) DeleteFileA(hv[i]);
}

/* ---- SD-209: q1440.kept.RegCreateKeyExW.*.without_the_privilege.* */
static void null_sacl(void)
{
    BYTE sacl[64]; ACL *acl = (ACL *)sacl; PSECURITY_DESCRIPTOR given; SECURITY_DESCRIPTOR sd; SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE }; BOOL p, d; PACL dacl;
    SID world = { 1, 1, SECURITY_WORLD_SID_AUTHORITY, { 0 } }; HKEY k; DWORD disp; LONG r;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;KA;;;WD)", 1, &given, 0); GetSecurityDescriptorDacl(given, &p, &dacl, &d);
    InitializeAcl(acl, sizeof sacl, ACL_REVISION); AddAuditAccessAce(acl, ACL_REVISION, KEY_ALL_ACCESS, &world, TRUE, TRUE);
    static const struct { const char *name; int null; LONG open; } c[] = { { "S1", 1, 0 }, { "S1", 1, 0 } /* it exists now */, { "S2\\new", 1, 2 }, { "S3", 0, 2 } };
    RegDeleteTreeA(CU, SUB "\\S"); put(CU, SUB "\\S", "v", REG_DWORD, 1, 0);
    for (int i = 0; i < 4; i++) {
        char n[100]; snprintf(n, sizeof n, SUB "\\S\\%s", c[i].name); k = (HKEY)55; disp = 77;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE); SetSecurityDescriptorSacl(&sd, TRUE, c[i].null ? 0 : acl, FALSE);
        r = RegCreateKeyExA(CU, n, 0, 0, 0, KEY_ALL_ACCESS, &sa, &k, &disp);
        CHECK(r == 5 && !k && disp == 77, "%s: %ld, key %p, disposition %lu", n, r, (void *)k, disp);
        CHECK((r = RegOpenKeyExA(CU, n, 0, KEY_READ, &k)) == c[i].open, "%s: %ld", n, r);
        if (r) continue;
        BYTE have[512]; DWORD size = sizeof have; char *text = 0;
        CHECK(!RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, have, &size) && ConvertSecurityDescriptorToStringSecurityDescriptorA(have, 1, DACL_SECURITY_INFORMATION, &text, 0) &&
              !strcmp(text, "D:(A;;KA;;;WD)"), "%s", text ? text : "?");
        LocalFree(text); RegCloseKey(k);
    }
    CHECK(RegOpenKeyExA(CU, SUB "\\S\\S2", 0, KEY_READ, &k) == 2, "no parent either"); LocalFree(given);
}

/* ---- the hive's file */
static char user_reg[MAX_PATH];
static ULONGLONG file_id(void)
{
    BY_HANDLE_FILE_INFORMATION i = { 0 }; HANDLE f = CreateFileA(user_reg, 0, 7, 0, OPEN_EXISTING, 0, 0);
    CHECK(GetFileInformationByHandle(f, &i), "%s", user_reg); CloseHandle(f);
    return (ULONGLONG)i.nFileIndexHigh << 32 | i.nFileIndexLow;
}
static void hive_file(void)
{
    snprintf(user_reg, sizeof user_reg, "%s\\user.reg", prefix); ULONGLONG id = file_id();
    CHECK(!self("set", SUB "\\F", "v", REG_DWORD, 1) && file_id() != id, "a process that changed a value writes the file at its end"); id = file_id();
    CHECK(!self("set", SUB "\\F", "v", REG_DWORD, 1) && file_id() == id, "the value it has already: not for that (REGSP-1)");
    CHECK(!self("vol", SUB "\\Vol", "v", REG_DWORD, 3) && file_id() == id, "nor for a volatile key (REGSP-1)");
    CHECK(get(CU, SUB "\\F", "v") == 1 && get(CU, SUB "\\Vol", "v") == 3, "both are there: %lx", get(CU, SUB "\\Vol", "v"));
    CHECK(!self("set", SUB "\\F", "v", REG_DWORD, 2) && file_id() != id && get(CU, SUB "\\F", "v") == 2 && get(CU, SUB "\\Vol", "v") == 3, "a change again");

    /* what a start replays stays small: 12 runs that set 600 values again (nothing to record), 12 that change 600 volatile ones */
    static const char *const step[] = { "same", "volatile" };
    for (int i = 0; i < 2; i++) {
        int bad = 0; for (int j = 0; j < 12; j++) bad += self("many", i ? SUB "\\ManyV" : SUB "\\Many", step[i], i, i ? 100 + (DWORD)j : 1) != 0;
        WIN32_FILE_ATTRIBUTE_DATA a = { 0 }; char lg[MAX_PATH]; snprintf(lg, sizeof lg, "%s.log", user_reg);
        CHECK(!bad && GetFileAttributesExA(lg, GetFileExInfoStandard, &a) && a.nFileSizeLow < (i ? 256u : 128u) * 1024, "%s: %d, the log has %lu bytes", step[i], bad, a.nFileSizeLow);
        CHECK(!self("get", i ? SUB "\\ManyV" : SUB "\\Many", "v599", 0, i ? 111 : 1), "%s: the values", step[i]);
    }

    /* another program (Lutris) put keys into the file; this process reads it again as a whole */
    static char text[1 << 20]; DWORD n = 0, w; HKEY k, d, c; HANDLE ev = CreateEventA(0, TRUE, FALSE, 0);
    CHECK(!RegOpenKeyExA(CU, SUB "\\F", 0, KEY_ALL_ACCESS, &k) && !RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE), "watch");
    HANDLE f = CreateFileA(user_reg, GENERIC_READ | GENERIC_WRITE, 7, 0, OPEN_EXISTING, 0, 0); CHECK(ReadFile(f, text, sizeof text, &n, 0) && n && n < sizeof text, "%lu", n);
    static const char more[] = "\n[Software\\\\W1440Answers\\\\F\\\\Put\\\\Deep] 131000000000000000\n#class=\"cls\"\n\"n\\\\a\"=dword:00000007\n\"s\"=\"a\\\\b \\\"c\\\" \\x00e9\\x4e2d\\n\"\n"
                               "\"\xC3\xA4\"=str(2):\"%PATH%\"\n\"t\"=sz:\"old \xC3\xA9\"\n\"e\"=\"\"\n\n[software\\\\w1440answers\\\\f\\\\PUT\\\\Next] 131000000000000000\n\"b\"=hex(3):0102ff\n";
    CHECK(SetFilePointer(f, 0, 0, FILE_END) != INVALID_SET_FILE_POINTER && WriteFile(f, more, sizeof more - 1, &w, 0) && w == sizeof more - 1, "write"); CloseHandle(f);
    CHECK(!self("set", SUB "\\G", "v", REG_DWORD, GetTickCount() | 1), "a write elsewhere");
    CHECK(get(k, "Put\\Deep", "n\\a") == 7 && !WaitForSingleObject(ev, 5000), "the new keys, and a watch of the tree sees their values: %lx", get(k, "Put\\Deep", "n\\a"));
    WCHAR s[40]; DWORD z = sizeof s, t = 0; char cls[20]; DWORD cl = sizeof cls; FILETIME time;
    CHECK(!RegOpenKeyExA(k, "Put\\Deep", 0, KEY_ALL_ACCESS, &d), "open");
    CHECK(!RegQueryValueExW(d, L"s", 0, &t, (BYTE *)s, &z) && t == REG_SZ && z == 24 && !wcscmp(s, L"a\\b \"c\" \u00e9\u4e2d\n"), "%lu %ls", z, s);
    z = sizeof s; CHECK(!RegQueryValueExW(d, L"\u00c4", 0, &t, (BYTE *)s, &z) && t == REG_EXPAND_SZ && !wcscmp(s, L"%PATH%"), "%ls", s);
    z = sizeof s; CHECK(!RegQueryValueExW(d, L"t", 0, &t, (BYTE *)s, &z) && t == REG_SZ && !wcscmp(s, L"old \u00e9"), "%ls", s);
    z = sizeof s; CHECK(!RegQueryValueExW(d, L"e", 0, &t, (BYTE *)s, &z) && t == REG_SZ && z == 2 && !*s, "%lu", z);
    CHECK(!RegQueryInfoKeyA(d, cls, &cl, 0, 0, 0, 0, &n, 0, 0, 0, &time) && !strcmp(cls, "cls") && n == 5 &&
          ((ULONGLONG)time.dwHighDateTime << 32 | time.dwLowDateTime) == 131000000000000000ull, "%s, %lu values, %lx%08lx", cls, n, time.dwHighDateTime, time.dwLowDateTime);
    z = sizeof s; CHECK(!RegGetValueW(k, L"Put\\Next", L"b", RRF_RT_REG_BINARY, 0, s, &z) && z == 3 && !memcmp(s, "\x01\x02\xff", 3), "the other key below it, %lu bytes", z);
    /* they are in the right hive at the right depth: a change below them reaches the other processes */
    /* the user's half of a key of HKEY_CLASSES_ROOT comes with a new key above it: a watch of the key itself is told (RGR-2) */
    CHECK(!put(LM, "Software\\Classes\\W1440X\\shell", "m", REG_DWORD, 1, 0) && !RegOpenKeyExA(HKEY_CLASSES_ROOT, "W1440X\\shell", 0, KEY_READ, &c), "HKCR"); ResetEvent(ev);
    CHECK(!RegNotifyChangeKeyValue(c, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) && get(c, 0, "u") == 0xE0000002, "watch");
    static const char half[] = "\n[Software\\\\Classes\\\\W1440X\\\\shell] 131000000000000000\n\"u\"=dword:00000005\n";
    f = CreateFileA(user_reg, GENERIC_WRITE, 7, 0, OPEN_EXISTING, 0, 0); CHECK(SetFilePointer(f, 0, 0, FILE_END) != INVALID_SET_FILE_POINTER && WriteFile(f, half, sizeof half - 1, &w, 0), "write"); CloseHandle(f);
    CHECK(!self("set", SUB "\\G", "v", REG_DWORD, GetTickCount() | 1) && get(c, 0, "u") == 5, "the user's half: %lx", get(c, 0, "u"));
    CHECK(!WaitForSingleObject(ev, 5000), "a watch of the key itself, whose new half is deep in a new tree");
    RegCloseKey(c); RegDeleteTreeA(CU, "Software\\Classes\\W1440X"); RegDeleteTreeA(LM, "Software\\Classes\\W1440X");
    CHECK(!put(d, "Mine", "v", REG_DWORD, 9, 0) && !self("get", SUB "\\F\\Put\\Deep\\Mine", "v", 0, 9), "written below them");
    RegCloseKey(d); CHECK(!RegDeleteTreeA(k, "Put") && !self("get", SUB "\\F\\Put\\Deep", "n\\a", 0, 0xE0000002), "deleted again");
    RegCloseKey(k); CloseHandle(ev);
}

int main(int argc, char **argv)
{
    const char *step = argc > 5 ? argv[1] : ""; DWORD type = argc > 5 ? strtoul(argv[4], 0, 10) : 0, v = argc > 5 ? strtoul(argv[5], 0, 10) : 0;
    if (!strcmp(step, "set") || !strcmp(step, "vol")) return (int)put(CU, argv[2], argv[3], type, v, *step == 'v' ? REG_OPTION_VOLATILE : 0);
    if (!strcmp(step, "many")) {
        HKEY k; LONG r = RegCreateKeyExA(CU, argv[2], 0, 0, type, KEY_ALL_ACCESS, 0, &k, 0); char n[16];
        for (int i = 0; i < 600 && !r; i++) { snprintf(n, sizeof n, "v%d", i); r = RegSetValueExA(k, n, 0, REG_DWORD, (const BYTE *)&v, 4); }
        return (int)r;
    }
    if (!strcmp(step, "get")) return get(CU, argv[2], argv[3]) != v;
    privileges();
    if (!strcmp(step, "load")) return (int)RegLoadKeyA(*argv[3] == 'm' ? LM : US, "W1440B", argv[2]);
    prefix = argc > 1 ? argv[1] : "";
    RegDeleteTreeA(CU, SUB);
    notified(); apc_rows(); hives(); null_sacl(); hive_file();
    RegDeleteTreeA(CU, SUB); RegDeleteKeyA(CU, SUB);
    printf(fails ? "%d checks failed\n" : "REGISTRY ANSWERS OK\n", fails);
    return fails ? 1 : 0;
}
