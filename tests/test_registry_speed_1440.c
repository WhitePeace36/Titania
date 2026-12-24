/* The registry's change log and snapshots between processes, and what deletes a tree. Run by tests/registry_speed.sh.
 *   deletes FILE   RegDeleteTreeW, reg.exe on keys that refuse; roots FILE: RegDeleteTreeW, RegDeleteKeyW, NtDeleteKey,
 *                  SHDeleteKeyW, reg.exe on the root keys of loaded hives and on HKEY_CLASSES_ROOT
 *                  itself, as recorded on Windows 11 26100 (q1440.import.*, .root.*, .names.*); values deleted one by one; FILE and FILE.reg: files to write
 *   classes        the machine's classes deleted while a class of the user is watched
 *   write u|m NAME a value in HKCU or HKLM and a normal end: a compaction
 *   spin | turns   a program that writes without a pause; how long another one waits for its turn
 *   blobs FILE | blobs-check   20 values of 1 MB; FILE: user.reg */
#include <windows.h>
#include <sddl.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CU HKEY_CURRENT_USER
#define LM HKEY_LOCAL_MACHINE
#define CR HKEY_CLASSES_ROOT
#define KEY "Software\\TTSave"
#define DEL "Software\\W1440Del"
#define DEN DEL "\\den"
#define USERCLASSES "Software\\Classes"

static HKEY create_k(HKEY root, const char *sub) { HKEY k = 0; return RegCreateKeyExA(root, sub, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0) ? 0 : k; }
static LONG set_dw(HKEY k, const char *n, DWORD v) { return RegSetValueExA(k, n, 0, REG_DWORD, (const BYTE *)&v, 4); }
static void put(HKEY root, const char *sub, const char *n) { HKEY k = create_k(root, sub); CHECK(k && !set_dw(k, n, 1), "%s", sub); RegCloseKey(k); }
static BOOL there(HKEY root, const char *sub) { HKEY k; if (RegOpenKeyExA(root, sub, 0, KEY_READ, &k)) return FALSE; RegCloseKey(k); return TRUE; }
/* a program's exit code, with what it wrote in out */
static DWORD run(const char *cmdline, char *out, DWORD size, DWORD ms)
{
    char cmd[1200]; HANDLE r = 0, w = 0; DWORD code = 99, n, at = 0;
    SECURITY_ATTRIBUTES sa = { sizeof sa, 0, TRUE };
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    snprintf(cmd, sizeof cmd, "%s", cmdline);
    if (out) { CreatePipe(&r, &w, &sa, 65536); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = w; }
    if (!CreateProcessA(0, cmd, 0, 0, out != 0, 0, 0, 0, &si, &pi)) return 98;
    if (out) { CloseHandle(w); while (at + 1 < size && ReadFile(r, out + at, size - 1 - at, &n, 0) && n) at += n; out[at] = 0; CloseHandle(r); }
    if (WaitForSingleObject(pi.hProcess, ms)) { TerminateProcess(pi.hProcess, 97); WaitForSingleObject(pi.hProcess, 5000); }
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
static void set_access(const char *path, const char *sddl)
{
    HKEY k; PSECURITY_DESCRIPTOR sd;
    CHECK(!RegOpenKeyExA(CU, path, 0, WRITE_DAC, &k), "%s", path);
    ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, 0);
    CHECK(!RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd), "%s", path);
    LocalFree(sd); RegCloseKey(k);
}
/* a tree with a key that refuses its delete, or everything */
static void refusing(const char *file)
{
    enum { TREE, REG, IMPORT };
    static const char *const how[] = { "RegDeleteTreeW", "reg_delete_f", "reg_import" };
    static const char *const in[] = { "no_refusal", "key_denies_DELETE", "child_denies_DELETE", "key_denies_KEY_ALL_ACCESS", "child_denies_KEY_ALL_ACCESS" };
#define ALL " den den\\one den\\two den\\two\\deep"
#define TWO " den den\\two den\\two\\deep"
    static const struct { DWORD ret; const char *left; } want[3][5] = {
        { { 0, "" }, { 5, " den" }, { 5, " den den\\two" }, { 5, ALL }, { 5, TWO } },
        { { 0, "" }, { 1, ALL }, { 1, TWO }, { 1, ALL }, { 1, TWO } },
        { { 0, "" }, { 0, " den" }, { 0, " den den\\two" }, { 0, ALL }, { 0, TWO } } };
    static const char *const keys[] = { "den", "den\\one", "den\\two", "den\\two\\deep" };
    char cmd[600], out[400], left[200], reg[MAX_PATH];
    snprintf(reg, sizeof reg, "%s.reg", file);
    FILE *f = fopen(reg, "w"); CHECK(f != 0, "%s", reg); if (!f) return;
    fprintf(f, "Windows Registry Editor Version 5.00\n\n[-HKEY_CURRENT_USER\\" DEN "]\n"); fclose(f);
    for (int h = 0; h < 3; h++) for (int c = 0; c < 5; c++) {
        const char *at = c == 1 || c == 3 ? DEN : DEN "\\two";
        put(CU, DEN, "v"); put(CU, DEN "\\one", "v"); put(CU, DEN "\\two", "v"); put(CU, DEN "\\two\\deep", "v");
        if (c) set_access(at, c < 3 ? "D:P(D;;SD;;;WD)(A;;KA;;;WD)" : "D:P(D;;KA;;;WD)");
        out[0] = 0;
        snprintf(cmd, sizeof cmd, h == REG ? "reg.exe delete \"HKCU\\" DEN "\" /f" : "reg.exe import \"%s\"", reg);
        DWORD r = h == TREE ? (DWORD)RegDeleteTreeW(CU, L"Software\\W1440Del\\den") : run(cmd, out, sizeof out, 10000);
        if (there(CU, DEL) && c && want[h][c].left[0]) set_access(at, "D:P(A;;KA;;;WD)");
        left[0] = 0;
        for (int i = 0; i < 4; i++) { char p[80]; snprintf(p, sizeof p, DEL "\\%s", keys[i]); if (there(CU, p)) { strcat(left, " "); strcat(left, keys[i]); } }
        CHECK(r == want[h][c].ret && !strcmp(left, want[h][c].left), "import.%s.%s: %lu, there:%s; %s", how[h], in[c], r, left, out);
        if (h == REG && c) CHECK(strstr(out, c == 2 || c == 4 ? "partially completed" : "Access is denied"), "%s: %s", in[c], out);
        if (want[h][c].left[0]) CHECK(!RegGetValueA(CU, DEN, "v", RRF_RT_REG_DWORD, 0, 0, 0), "import.%s.%s: the key that stays has its value", how[h], in[c]);
        RegDeleteTreeA(CU, DEL);
    }
}
static LONG (WINAPI *nt_delete)(HANDLE);
static LONG (WINAPI *sh_delete)(HKEY, LPCSTR);
static void counts(HKEY root, const char *sub, char *s)
{
    HKEY k; DWORD keys = 99, values = 99;
    if (root && RegOpenKeyExA(root, sub, 0, KEY_READ, &k)) { strcpy(s, "gone"); return; }
    if (!root) k = (HKEY)sub;
    RegQueryInfoKeyA(k, 0, 0, 0, &keys, 0, 0, &values, 0, 0, 0, 0);
    if (root) RegCloseKey(k);
    sprintf(s, "keys=%lu values=%lu", keys, values);
}
/* the root key of a loaded hive goes with RegUnLoadKey only */
static void roots(const char *file)
{
    enum { NT, KEY_, TREE, TREE_HANDLE, SHELL, REG, N };
    static const char *const how[] = { "NtDeleteKey", "RegDeleteKeyW", "RegDeleteTreeW.root_and_name", "RegDeleteTreeW.handle_and_NULL", "SHDeleteKeyW", "reg_delete_f" };
    static const DWORD ret[] = { 0xC0000121, 5, 5, 0, 5, 1 };
    static const struct { HKEY root; const char *name; } at[] = { { HKEY_USERS, "TTRoot" }, { HKEY_USERS, "S-1-5-21-1440-2-3-1001_Classes" }, { LM, "TTRoot" } };
    char was[60], is[60], again[60], want[60], out[300], src[MAX_PATH];
    for (int c = 0; c < 2; c++) {   /* keys_and_values, only_a_value */
        snprintf(src, sizeof src, "%s.%d", file, c);
        put(CU, DEL, "v");
        if (!c) { put(CU, DEL "\\a\\deep", "v"); put(CU, DEL "\\b", "v"); put(CU, DEL "\\c", "v"); }
        HKEY k = create_k(CU, DEL);
        CHECK(!RegSaveKeyExA(k, src, 0, REG_LATEST_FORMAT), "save"); RegCloseKey(k); RegDeleteTreeA(CU, DEL);
        for (int p = 0; p < 3; p++) for (int h = 0; h < N; h++) {
            CHECK(CopyFileA(src, file, FALSE), "copy");
            LONG l = RegLoadKeyA(at[p].root, at[p].name, file); DWORD r = 99;
            CHECK(!l, "load %ld", l);
            counts(at[p].root, at[p].name, was); out[0] = 0;
            if (h == NT || h == TREE_HANDLE) {
                RegOpenKeyExA(at[p].root, at[p].name, 0, KEY_ALL_ACCESS, &k);
                r = (DWORD)(h == NT ? nt_delete(k) : RegDeleteTreeW(k, 0)); RegCloseKey(k);
            } else if (h == REG) {
                char cmd[100]; snprintf(cmd, sizeof cmd, "reg.exe delete %s\\%s /f", at[p].root == LM ? "HKLM" : "HKU", at[p].name);
                r = run(cmd, out, sizeof out, 10000);
            }
            else r = (DWORD)(h == KEY_ ? RegDeleteKeyA(at[p].root, at[p].name) : h == TREE ? RegDeleteTreeA(at[p].root, at[p].name) : sh_delete(at[p].root, at[p].name));
            snprintf(want, sizeof want, h == NT || h == KEY_ ? "%s" : h == TREE_HANDLE ? "keys=0 values=0" : "keys=0 values=1", was);
            counts(at[p].root, at[p].name, is);
            LONG u = RegUnLoadKeyA(at[p].root, at[p].name);
            l = RegLoadKeyA(at[p].root, at[p].name, file); counts(at[p].root, at[p].name, again); RegUnLoadKeyA(at[p].root, at[p].name);
            CHECK(r == ret[h] && !strcmp(is, want) && !u && !l && !strcmp(again, want), "root.%s.%s.%d: %lx, %s; unload=%ld; loaded again: %s (%ld), not %s; %s", how[h], at[p].name, c, r, is, u, again, l, want, out);
            if (h == REG) CHECK(strstr(out, "Access is denied"), "%s", out);
        }
        HKEY a = 0;
        CHECK(CopyFileA(src, file, FALSE) && !RegLoadAppKeyA(file, &a, KEY_ALL_ACCESS, 0, 0), "application hive");
        counts(0, (const char *)a, was);
        DWORD r = (DWORD)nt_delete(a); counts(0, (const char *)a, is);
        CHECK(r == 0xC0000121 && !strcmp(is, was), "root.NtDeleteKey.RegLoadAppKey.%d: %lx, %s", c, r, is);
        RegCloseKey(a);
    }
}
/* the classes by the names of their roots */
static void class_roots(void)
{
    char name[200] = ""; BYTE b[200]; DWORD n = sizeof b; HANDLE t; char *sid;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t); GetTokenInformation(t, TokenUser, b, n, &n); CloseHandle(t);
    ConvertSidToStringSidA(((TOKEN_USER *)b)->User.Sid, &sid); snprintf(name, sizeof name, "%s_Classes", sid); LocalFree(sid);
    put(CU, USERCLASSES "\\TTCls\\deep", "v"); put(CU, USERCLASSES, "TTVal"); put(LM, USERCLASSES "\\TTMach", "v");
    LONG r;
    static const WCHAR *const none[] = { L"\\", L"\\\\", L"", 0 };
    for (int i = 0; i < 4; i++) {   /* (NULL: not recorded) */
        r = RegDeleteTreeW(CR, none[i]);
        CHECK(r == 8 && there(CU, USERCLASSES "\\TTCls\\deep") && there(LM, USERCLASSES "\\TTMach"), "names.RegDeleteTreeW %d: %ld", i, r);
        if (none[i]) { r = RegDeleteKeyW(CR, none[i]); CHECK(r == 5 && there(CU, USERCLASSES "\\TTCls\\deep"), "names.RegDeleteKeyW %d: %ld", i, r); }
    }
    r = RegDeleteTreeW(CU, L"\\"); CHECK(r == 161 && there(CU, USERCLASSES), "HKEY_CURRENT_USER: %ld", r);
    /* HKEY_USERS\<SID>_Classes: the root of a hive on Windows (root.*.HKU_like_a_SID_Classes) */
    r = RegDeleteKeyA(HKEY_USERS, name); CHECK(r == 5 && there(CU, USERCLASSES "\\TTCls\\deep"), "RegDeleteKeyA %s: %ld", name, r);
    r = RegDeleteTreeA(HKEY_USERS, name);
    CHECK(r == 5 && !there(CU, USERCLASSES "\\TTCls") && !RegGetValueA(CU, USERCLASSES, "TTVal", RRF_RT_REG_DWORD, 0, 0, 0), "RegDeleteTreeA %s: %ld, the user's classes %s", name, r, there(CU, USERCLASSES) ? "without their value" : "gone");
    r = RegDeleteKeyA(HKEY_USERS, name); CHECK(r == 5 && there(CU, USERCLASSES), "RegDeleteKeyA %s, empty: %ld", name, r);
    CHECK(there(HKEY_USERS, name), "%s", name);
}
static double each(HKEY k, int n)   /* the cycles of one RegEnumValue and RegDeleteValue, for n values */
{
    char s[40], w[40]; ULONG64 a, b; DWORD l;
    for (int i = 0; i < n; i++) { snprintf(s, sizeof s, "v%d", i * 7919 % n); CHECK(!set_dw(k, s, (DWORD)i), "%s", s); }
    QueryThreadCycleTime(GetCurrentThread(), &a);
    for (int i = 0; i < n; i++) {
        snprintf(w, sizeof w, "v%d", i * 7919 % n); l = sizeof s;
        if (RegEnumValueA(k, 0, s, &l, 0, 0, 0, 0) || strcmp(s, w) || RegDeleteValueA(k, s)) { CHECK(0, "value %d of %d: %s, not %s", i, n, s, w); break; }
    }
    QueryThreadCycleTime(GetCurrentThread(), &b);
    return (double)(b - a) / n;
}
static void values(void)
{
    HKEY k = create_k(CU, DEL "\\values"); char s[40]; DWORD l, d, dl;
    double few = each(k, 200), many;
    for (int i = 0; i < 4; i++) { double t = each(k, 200); if (t < few) few = t; }
    many = each(k, 4000);
    printf("one of 200 values: %.0f cycles, one of 4000: %.0f\n", few, many);
    CHECK(many < 4 * few, "%.1f times as long", many / few);
    /* deleted from the middle, written again, made again: the order they were made in */
    static const char *const names[] = { "z", "b", "y", "a", "x" }, *const left[] = { "z", "y", "x", "b" };
    for (int i = 0; i < 5; i++) set_dw(k, names[i], (DWORD)i);
    l = sizeof s; CHECK(!RegEnumValueA(k, 3, s, &l, 0, 0, 0, 0) && !strcmp(s, "a"), "%s", s);
    CHECK(!RegDeleteValueA(k, "a"), "a"); l = sizeof s; CHECK(!RegEnumValueA(k, 3, s, &l, 0, 0, 0, 0) && !strcmp(s, "x"), "%s", s);
    set_dw(k, "Y", 77); CHECK(!RegDeleteValueA(k, "b"), "b"); set_dw(k, "b", 78);
    for (DWORD i = 0; i < 4; i++) {
        l = sizeof s; dl = 4; d = 0;
        CHECK(!RegEnumValueA(k, i, s, &l, 0, 0, (BYTE *)&d, &dl) && !strcmp(s, left[i]) && d == (i == 1 ? 77 : i == 3 ? 78 : i == 2 ? 4 : 0), "%lu: %s %lu", i, s, d);
    }
    l = sizeof s; CHECK(RegEnumValueA(k, 4, s, &l, 0, 0, 0, 0) == ERROR_NO_MORE_ITEMS, "a fifth value");
    RegCloseKey(k); RegDeleteTreeA(CU, DEL);
}
/* a class only the user has is watched, and the machine's classes go: who looks for the machine's half must not make it */
static void classes(void)
{
    HKEY k; HANDLE ev = CreateEventA(0, TRUE, FALSE, 0);
    put(CU, USERCLASSES "\\TTUserOnly", "v");
    CHECK(!RegOpenKeyExA(CR, "TTUserOnly", 0, KEY_READ, &k), "open");
    CHECK(!RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE), "watch");
    LONG r = RegDeleteTreeA(LM, USERCLASSES);
    CHECK(!r, "delete %ld", r);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "the watched key did not change");
    put(CU, USERCLASSES "\\TTUserOnly", "w");
    CHECK(!WaitForSingleObject(ev, 5000), "the watch is still there");
}
struct spin { volatile LONG n, stop, ready; };
static struct spin *shared(void)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, sizeof(struct spin), "TTRegSpin");
    return (struct spin *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
}
static int by_size(const void *a, const void *b) { return *(const LONG *)a < *(const LONG *)b ? -1 : *(const LONG *)a > *(const LONG *)b; }
static void turns(void)
{
    struct spin *s = shared(); HKEY k = create_k(CU, KEY); LONG d[41];
    for (int i = 0; !s->ready && i < 10000; i++) Sleep(1);
    CHECK(s->ready, "the other program");
    for (int i = 0; i < 41; i++) {
        LONG a = s->n;
        CHECK(!set_dw(k, "Turn", (DWORD)i), "turn %d", i);
        d[i] = s->n - a;
        for (a = s->n; s->n - a < 3;) Sleep(0);
    }
    s->stop = 1;
    qsort(d, 41, sizeof *d, by_size);
    printf("changes of the other program during one: half of the time up to %ld, at most %ld\n", d[20], d[40]);
    /* the lock is taken twice, once to read what is new: each time the change under way and those before the turn is seen go by */
    CHECK(d[20] <= 10, "%ld", d[20]);
}
#define MB (1024 * 1024)
static BYTE *blob(int i) { static BYTE b[MB]; for (DWORD j = 0; j < MB; j++) b[j] = (BYTE)(j * 7 + j / 256 + (DWORD)i); return b; }
static ULONG64 file_index(const char *f)
{
    BY_HANDLE_FILE_INFORMATION i = { 0 };
    HANDLE h = CreateFileA(f, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, OPEN_EXISTING, 0, 0);
    CHECK(GetFileInformationByHandle(h, &i), "%s", f); CloseHandle(h);
    return (ULONG64)i.nFileIndexHigh << 32 | i.nFileIndexLow;
}
static void blobs(const char *f)
{
    HKEY k = create_k(CU, KEY); int n = 0; ULONG64 was = file_index(f), is;
    for (int i = 0; i < 20; i++) {
        CHECK(!RegSetValueExA(k, "Blob", 0, REG_BINARY, blob(i), MB), "blob %d", i);
        if ((is = file_index(f)) != was) { n++; was = is; }
    }
    CHECK(n <= 2, "20 writes of 1 MB wrote the whole hive %d times", n);
    TerminateProcess(GetCurrentProcess(), fails ? 1 : (printf("blobs OK\n"), fflush(stdout), 0));   /* killed: nothing is lost */
}
int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "", *a = argc > 2 ? argv[2] : "";
    if (!strcmp(c, "deletes")) refusing(a);
    else if (!strcmp(c, "roots")) {
        char exe[MAX_PATH], cmd[MAX_PATH + 20];
        *(FARPROC *)&nt_delete = GetProcAddress(GetModuleHandleA("ntdll"), "NtDeleteKey");
        *(FARPROC *)&sh_delete = GetProcAddress(LoadLibraryA("shlwapi"), "SHDeleteKeyA");
        privileges(); roots(a); values(); class_roots();
        GetModuleFileNameA(0, exe, sizeof exe); snprintf(cmd, sizeof cmd, "\"%s\" classes", exe);
        DWORD r = run(cmd, 0, 0, 5000); CHECK(!r, "the machine's classes deleted: %lu (97: it hung)", r);
    }
    else if (!strcmp(c, "classes")) classes();
    else if (!strcmp(c, "write")) { HKEY k = create_k(*a == 'm' ? LM : CU, KEY); CHECK(!set_dw(k, argv[3], 1), "write"); }
    else if (!strcmp(c, "spin")) { struct spin *s = shared(); HKEY k = create_k(CU, KEY); DWORD t = GetTickCount(); while (!s->stop && GetTickCount() - t < 10000) { set_dw(k, "Spin", (DWORD)s->n); InterlockedIncrement(&s->n); s->ready = 1; } }
    else if (!strcmp(c, "turns")) turns();
    else if (!strcmp(c, "blobs")) blobs(a);
    else if (!strcmp(c, "blobs-check")) {
        HKEY k = create_k(CU, KEY); DWORD l = MB, t = 0; BYTE *b = malloc(MB);
        CHECK(!RegQueryValueExA(k, "Blob", 0, &t, b, &l) && t == REG_BINARY && l == MB && !memcmp(b, blob(19), MB), "type %lu, %lu bytes", t, l);
    }
    else CHECK(0, "unknown step '%s'", c);
    printf(fails ? "%s FAILED\n" : "%s OK\n", c);
    fflush(stdout);
    return fails ? 1 : 0;
}
