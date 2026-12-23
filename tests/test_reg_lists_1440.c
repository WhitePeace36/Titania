/* Wave 1440: lists of registry keys and values are read in one piece (tt_reg_list_keys, tt_reg_list_values). Bug: about 25 places
 * read them with an index that counts up, one call per entry; when another process deleted a key or value before the index, the next
 * entry was skipped, when it added one, an entry came twice: a restricted site became an Internet one for the life of the process,
 * reg export wrote a backup without a key and said 0, a Windows Installer rollback lost what it had skipped, TreeSetNamedSecurityInfo
 * left a subkey with its old rights and returned success. A key that could not be read counted as empty.
 * A second process creates and deletes entries before the ones each function must list: these must all be there, once, in every run.
 * Values are listed in the order they were made in, so there the second process deletes them in turn and makes each one again: at
 * any moment at most one is missing and none is there twice.
 *   (no argument)          everything
 *   PLACE...               only those places
 *   churn | firewall       the second process; a process that loads the firewall rules
 *   envstorm DIR | envcheck   HKCU\Environment, read when a program is started from Linux (run_tests.sh) */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <comcat.h>
#include <dmo.h>
#include <dmoreg.h>
#include <dshow.h>
#include <mfapi.h>
#include <mftransform.h>
#include <msi.h>
#include <msiquery.h>
#include <netfw.h>
#include <ntsecapi.h>
#include <urlmon.h>
#include <wbemcli.h>
#include <wincrypt.h>
#include <mssip.h>
#include <stdio.h>
#include <string.h>

static int fails;
static const GUID NIL;
#define CHECK(c) do { SetLastError(0xBADF00D); if (!(c)) { printf("FAIL line %d: %s (error %#lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CU HKEY_CURRENT_USER
#define LM HKEY_LOCAL_MACHINE
#define BASE L"Software\\W1440"

/* ------------------------------------------------------------------ the second process */
enum { CALM, KEYS, VALUES, QUIT };
struct order { volatile LONG seq, done[2]; int kind, first, n; ULONG_PTR root; WCHAR path[300], fmt[100]; };
static struct order *order;
static HANDLE churner;

static void map_order(void)
{
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *order, L"w1440_reg_lists");
    order = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *order);
}
/* KEYS: makes the keys fmt % 0..2 and deletes them; VALUES: deletes the value fmt % i and makes it again, for each i in turn.
 * A thread of this process (me = 1) does the first with the keys fmt % 3..5: it meets the reader far more often */
static DWORD WINAPI churn(void *arg)
{
    int me = arg != NULL;
    for (LONG seq = 0;;) {
        while (order->seq == seq) Sleep(1);
        seq = order->seq;
        struct order o = *order;
        if (o.kind == QUIT) return 0;
        if (o.kind == CALM || (me && o.kind == VALUES)) { order->done[me] = seq; continue; }
        for (int i = 0; order->seq == seq; i = (i + 1) % o.n) {
            WCHAR name[120]; HKEY k, s;
            if (RegCreateKeyExW((HKEY)o.root, o.path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) continue;
            for (; order->seq == seq; i = (i + 1) % o.n) {
                LONG r = 0;
                if (o.kind == KEYS) {
                    for (int j = me * 3; j < me * 3 + 3 && !r; j++) { swprintf(name, 120, o.fmt, j); if (!(r = RegCreateKeyExW(k, name, 0, NULL, 0, KEY_READ, NULL, &s, NULL))) RegCloseKey(s); }
                    for (int j = me * 3; j < me * 3 + 3; j++) { swprintf(name, 120, o.fmt, j); RegDeleteKeyW(k, name); }
                } else {
                    BYTE d[1000]; DWORD t, size = sizeof d;
                    swprintf(name, 120, o.fmt, o.first + i);
                    if (!(r = RegQueryValueExW(k, name, NULL, &t, d, &size)) && !(r = RegDeleteValueW(k, name))) r = RegSetValueExW(k, name, 0, t, d, size);
                }
                order->done[me] = seq;
                if (r) break;   /* the key itself was deleted: it is made again */
            }
            RegCloseKey(k);
        }
    }
}
static void give(int kind, HKEY root, const WCHAR *path, const WCHAR *fmt, int first, int n)
{
    order->kind = kind; order->root = (ULONG_PTR)root; order->first = first; order->n = n;
    if (path) { wcscpy(order->path, path); wcscpy(order->fmt, fmt); }
    LONG seq = InterlockedIncrement(&order->seq);
    if (kind != QUIT) while ((order->done[0] != seq || order->done[1] != seq) && WaitForSingleObject(churner, 0) == WAIT_TIMEOUT) SwitchToThread();
}
static void storm(HKEY root, const WCHAR *path, const WCHAR *fmt) { give(KEYS, root, path, fmt, 0, 1); }
static void storm_values(HKEY root, const WCHAR *path, const WCHAR *fmt, int first, int n) { give(VALUES, root, path, fmt, first, n); }
static void calm(void) { give(CALM, NULL, NULL, NULL, 0, 0); }

/* ------------------------------------------------------------------ helpers */
#define MS 60   /* per place */
/* runs the block until the time is over or a run was wrong (it sets bad) */
#define RUNS(place) { int runs = 0; int bad = 0; const char *pl = place; for (ULONGLONG stop = GetTickCount64() + MS; !bad && (!runs || GetTickCount64() < stop); runs++) {
#define END } calm(); if (bad) { printf("FAIL %s: wrong in run %d\n", pl, runs); fails++; } }

static HKEY make(HKEY root, const WCHAR *path)
{
    HKEY k = NULL;
    LONG r = RegCreateKeyExW(root, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    if (r) { printf("FAIL cannot make %ls: %ld\n", path, r); fails++; }
    return k;
}
static void make_keys(HKEY root, const WCHAR *path, const WCHAR *fmt, int n)
{
    WCHAR name[300]; HKEY k = make(root, path);
    for (int i = 0; i < n; i++) { swprintf(name, 300, fmt, i); RegCloseKey(make(k, name)); }
    RegCloseKey(k);
}
static void put_dword(HKEY root, const WCHAR *path, const WCHAR *name, DWORD v)
{
    HKEY k = make(root, path);
    RegSetValueExW(k, name, 0, REG_DWORD, (BYTE *)&v, 4); RegCloseKey(k);
}
static void put_text(HKEY root, const WCHAR *path, const WCHAR *name, const WCHAR *v)
{
    HKEY k = make(root, path);
    RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2); RegCloseKey(k);
}
#define DENIED L"D:P(D;;KA;;;WD)"
#define ALLOWED L"D:P(A;;KA;;;WD)"
static LONG set_access(HKEY root, const WCHAR *path, const WCHAR *sddl)
{
    HKEY k; PSECURITY_DESCRIPTOR sd;
    LONG r = RegOpenKeyExW(root, path, 0, WRITE_DAC, &k);
    if (r) return r;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL);
    r = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); RegCloseKey(k);
    return r;
}
/* which of n numbered things were seen, and how often */
static BYTE seen[8192];
static void see(int i) { if (i >= 0 && i < (int)sizeof seen) seen[i]++; }
static int missing(int n) { int m = 0; for (int i = 0; i < n; i++) m += !seen[i]; return m; }
static int twice(int n) { int m = 0; for (int i = 0; i < n; i++) m += seen[i] > 1; return m; }

/* console programs, also several at a time: end() gives the exit code, and out holds what it wrote. ask: what it must write
 * before before_answer runs and "y" is sent */
static char out[4000000];
struct program { HANDLE process, out, in; };
static struct program start(const WCHAR *line)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; struct program p; HANDLE w, ir; WCHAR cmd[600];
    CreatePipe(&p.out, &w, &sa, 1 << 20); CreatePipe(&ir, &p.in, &sa, 0);
    SetHandleInformation(p.out, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(p.in, HANDLE_FLAG_INHERIT, 0);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = ir; si.hStdOutput = si.hStdError = w;
    wcscpy(cmd, line);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(w); CloseHandle(ir); CloseHandle(pi.hThread);
    p.process = pi.hProcess;
    return p;
}
static DWORD end_ask(struct program p, const char *ask, void (*before_answer)(void))
{
    DWORD code = 0xDEAD, have = 0, n;
    while (ReadFile(p.out, out + have, sizeof out - 1 - have, &n, NULL) && n) {
        have += n; out[have] = 0;
        if (ask && strstr(out, ask)) { ask = NULL; before_answer(); WriteFile(p.in, "y\r\n", 3, &n, NULL); }
    }
    out[have] = 0;
    WaitForSingleObject(p.process, 20000); GetExitCodeProcess(p.process, &code);
    CloseHandle(p.process); CloseHandle(p.out); CloseHandle(p.in);
    return code;
}
static DWORD end(struct program p) { return end_ask(p, NULL, NULL); }
/* a .reg file as chars */
static BOOL load(const WCHAR *file)
{
    static WCHAR t[4000000]; DWORD n = 0;
    HANDLE f = CreateFileW(file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    ReadFile(f, t, sizeof t, &n, NULL); CloseHandle(f);
    for (DWORD i = 0; i < n / 2; i++) out[i] = (char)t[i];
    out[n / 2] = 0;
    return TRUE;
}
static void see_all(const char *before, int digits)   /* every "before123" in out */
{
    memset(seen, 0, sizeof seen);
    for (const char *p = out; (p = strstr(p, before)); ) { p += strlen(before); char d[8] = ""; memcpy(d, p, digits); see(atoi(d)); }
}

/* ------------------------------------------------------------------ the places */
static void zonemap(void)
{
    static const WCHAR DOM[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains";
    IInternetSecurityManager *sm = NULL; WCHAR b[300]; DWORD z;
    for (int i = 0; i < 200; i++) { swprintf(b, 300, L"%ls\\tt%03d.invalid", DOM, i); put_dword(CU, b, L"*", 4); }
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK);
#define RELOAD() (IInternetSecurityManager_SetZoneMapping(sm, 2, L"http://reload.invalid", 0), IInternetSecurityManager_SetZoneMapping(sm, 2, L"http://reload.invalid", 1))
#define ZONE(u) (z = 99, IInternetSecurityManager_MapUrlToZone(sm, u, &z, 0), z)
    storm(CU, DOM, L"0%d.invalid");
    RUNS("zone map: a restricted site") RELOAD(); for (int i = 0; i < 200; i++) { swprintf(b, 300, L"http://tt%03d.invalid/", i); bad |= ZONE(b) != 4; } END
    /* what cannot be read is Restricted, not Internet, and is read as soon as it can be */
    swprintf(b, 300, L"%ls\\den.invalid", DOM); put_dword(CU, b, L"*", 2);
    CHECK(!set_access(CU, b, DENIED)); RELOAD();
    CHECK(ZONE(L"http://den.invalid/") == 4); CHECK(ZONE(L"http://www.den.invalid/") == 4); CHECK(ZONE(L"http://free.invalid/") == 3);
    CHECK(!set_access(CU, b, ALLOWED));
    CHECK(ZONE(L"http://den.invalid/") == 2);
    swprintf(b, 300, L"%ls\\par.invalid\\kid", DOM); put_dword(CU, b, L"*", 2);
    CHECK(!set_access(CU, b, DENIED)); RELOAD();
    CHECK(ZONE(L"http://kid.par.invalid/") == 4); CHECK(ZONE(L"http://other.par.invalid/") == 3);
    CHECK(!set_access(CU, b, ALLOWED));
    CHECK(ZONE(L"http://kid.par.invalid/") == 2);
    CHECK(!set_access(CU, DOM, DENIED)); RELOAD();
    CHECK(ZONE(L"http://free.invalid/") == 4);
    CHECK(!set_access(CU, DOM, ALLOWED));
    CHECK(ZONE(L"http://free.invalid/") == 3); CHECK(ZONE(L"http://den.invalid/") == 2);
    IInternetSecurityManager_Release(sm);
}

/* TreeSetNamedSecurityInfo: which subkeys it came to; the ones named "gone" are deleted meanwhile */
static VOID WINAPI visited(LPWSTR name, DWORD status, PPROG_INVOKE_SETTING s, PVOID gone, BOOL set)
{
    (void)status; (void)s; (void)set;
    WCHAR *p = wcsrchr(name, '\\');
    if (p[1] == 'k') see(_wtoi(p + 2));
    if (gone && !wcscmp(p, L"\\gone")) CHECK(!RegDeleteKeyW(CU, BASE L"\\few\\gone"));
}
static DWORD tree_set(const WCHAR *key, const WCHAR *sddl, void *arg)
{
    PSECURITY_DESCRIPTOR sd; PACL acl; BOOL has, def; WCHAR name[300];
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL);
    GetSecurityDescriptorDacl(sd, &has, &acl, &def);
    memset(seen, 0, sizeof seen);
    swprintf(name, 300, L"CURRENT_USER\\%ls", key);
    DWORD r = TreeSetNamedSecurityInfoW(name, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL, TREE_SEC_INFO_SET, (FN_PROGRESS)(void *)visited, ProgressInvokeEveryObject, arg);
    LocalFree(sd);
    return r;
}
static void treeset(void)
{
    make_keys(CU, BASE L"\\tree", L"k%03d", 200);
    storm(CU, BASE L"\\tree", L"a%d");
    RUNS("TreeSetNamedSecurityInfo") tree_set(BASE L"\\tree", ALLOWED, NULL); bad = missing(200) || twice(200); END
    /* all of them, however many (it stopped after 4096 and said success) */
    make_keys(CU, BASE L"\\many", L"k%04d", 4200);
    CHECK(tree_set(BASE L"\\many", ALLOWED, NULL) == ERROR_SUCCESS); CHECK(!missing(4200));
    /* new rights without "list the subkeys": the subkeys get them too; the next time they cannot be found, which is an error */
    make_keys(CU, BASE L"\\few", L"k%d", 3);
    RegCloseKey(make(CU, BASE L"\\few\\gone"));
    CHECK(tree_set(BASE L"\\few", ALLOWED, L"") == ERROR_SUCCESS); CHECK(!missing(3));   /* a key deleted before its subkeys are listed */
    CHECK(tree_set(BASE L"\\few", L"D:P(A;;0xF0037;;;WD)", NULL) == ERROR_SUCCESS); CHECK(!missing(3));
    CHECK(tree_set(BASE L"\\few", L"D:P(A;;0xF0037;;;WD)", NULL) == ERROR_ACCESS_DENIED); CHECK(missing(3) == 3);
}

static void delete_va(void) { CHECK(!RegDeleteKeyW(CU, BASE L"\\va")); }
#define KEY "HKCU\\Software\\W1440\\"
#define T(s) L"C:\\windows\\temp\\w1440" s
#define NOT_THERE(f) (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES)
static void regexe(void)
{
    struct program q[9], p[3]; HKEY k; WCHAR b[300], c[300]; static BYTE big[200000], back[200000]; DWORD t, n;
    /* these run while the lists below are tested; they use other keys.
     * the values as they were made: order, types, no data, data over 64 KB, a long name */
    const struct { const WCHAR *name; DWORD type, size; } v[] = { { L"z", REG_SZ, 6 }, { L"a", REG_DWORD, 4 }, { L"", REG_EXPAND_SZ, 6 }, { L"big", REG_BINARY, sizeof big },
        { L"m", REG_MULTI_SZ, 6 }, { L"q", REG_QWORD, 8 }, { L"empty", REG_NONE, 0 }, { L"odd", 0x1234, 3 }, { b, REG_BINARY, 100000 }, { L"b", REG_SZ, 6 } };
    for (DWORD i = 0; i < sizeof big; i++) big[i] = (BYTE)(i % 251 + 1);
    memcpy(big, "x\0y\0\0\0", 6);   /* (texts end with a 0) */
    for (int i = 0; i < 299; i++) b[i] = 'n';
    b[299] = 0;
    k = make(CU, BASE L"\\vals");
    for (int i = 0; i < 10; i++) CHECK(!RegSetValueExW(k, v[i].name, 0, v[i].type, big, v[i].size));
    RegCloseKey(k);
    for (int i = 0; i < 2; i++) {   /* a value of its own in the 32-bit and in the 64-bit view */
        CHECK(!RegCreateKeyExW(LM, BASE L"\\view", 0, NULL, 0, KEY_ALL_ACCESS | (i ? KEY_WOW64_64KEY : KEY_WOW64_32KEY), NULL, &k, NULL));
        CHECK(!RegSetValueExW(k, i ? L"v64" : L"v32", 0, REG_SZ, (const BYTE *)L"x", 4)); RegCloseKey(k);
    }
    make_keys(CU, BASE L"\\den", L"k%d", 3);
    CHECK(!set_access(CU, BASE L"\\den\\k1", DENIED));
    put_dword(CU, BASE L"\\va", L"v", 1);
    q[0] = start(L"reg copy " KEY "vals " KEY "vals2 /f");
    q[1] = start(L"reg export HKLM\\Software\\W1440\\view C:\\windows\\temp\\w1440c.reg /y /reg:32");
    q[2] = start(L"reg export HKLM\\Software\\W1440\\view C:\\windows\\temp\\w1440d.reg /y /reg:64");
    q[3] = start(L"reg export " KEY "den C:\\windows\\temp\\w1440e.reg /y");
    q[4] = start(L"C:\\windows\\regedit.exe /s /e C:\\windows\\temp\\w1440f.reg HKEY_CURRENT_USER\\Software\\W1440\\den");
    q[5] = start(L"reg copy " KEY "den " KEY "den2 /s /f");
    q[6] = start(L"reg query " KEY "den /s");
    q[7] = start(L"reg query " KEY "den /s /v v");
    q[8] = start(L"reg delete " KEY "va /va");

    make_keys(CU, BASE L"\\exp", L"k%04d", 3000);
    storm(CU, BASE L"\\exp", L"a%d");
    p[0] = start(L"reg export " KEY "exp C:\\windows\\temp\\w1440a.reg /y");
    p[1] = start(L"reg query " KEY "exp");
    p[2] = start(L"reg copy " KEY "exp " KEY "copy /s /f");
    CHECK(end(p[0]) == 0); CHECK(load(T("a.reg"))); see_all("\\exp\\k", 4); CHECK(!missing(3000) && !twice(3000));
    CHECK(end(p[1]) == 0); see_all("\\exp\\k", 4); CHECK(!missing(3000) && !twice(3000));
    CHECK(end(p[2]) == 0);
    calm();
    memset(seen, 0, sizeof seen); k = make(CU, BASE L"\\copy");
    for (DWORD i = 0; n = 300, !RegEnumKeyExW(k, i, c, &n, NULL, NULL, NULL, NULL); i++) if (c[0] == 'k') see(_wtoi(c + 1));
    CHECK(!missing(3000)); RegCloseKey(k);
    for (int i = 0; i < 900; i++) { swprintf(c, 300, L"v%03d", i); put_dword(CU, BASE L"\\expv", c, i); }
    storm_values(CU, BASE L"\\expv", L"v%03d", 0, 900);
    p[0] = start(L"reg export " KEY "expv C:\\windows\\temp\\w1440b.reg /y");
    p[1] = start(L"reg query " KEY "expv");
    CHECK(end(p[0]) == 0); CHECK(load(T("b.reg"))); see_all("\r\n\"v", 3); CHECK(missing(900) <= 1 && !twice(900));
    CHECK(end(p[1]) == 0); see_all("\n    v", 3); CHECK(missing(900) <= 1 && !twice(900));
    calm();

    CHECK(end(q[0]) == 0);
    k = make(CU, BASE L"\\vals2");
    for (int i = 0; i <= 10; i++) {
        WCHAR name[400]; DWORD nl = 400;
        n = sizeof back; t = 99;
        LONG r = RegEnumValueW(k, i, name, &nl, NULL, &t, back, &n);
        if (i == 10) CHECK(r == ERROR_NO_MORE_ITEMS);
        else CHECK(!r && !wcscmp(name, v[i].name) && t == v[i].type && n == v[i].size && !memcmp(back, big, n));
    }
    RegCloseKey(k);
    CHECK(end(q[1]) == 0); CHECK(load(T("c.reg")) && strstr(out, "\"v32\"") && !strstr(out, "\"v64\""));
    CHECK(end(q[2]) == 0); CHECK(load(T("d.reg")) && strstr(out, "\"v64\"") && !strstr(out, "\"v32\""));
    /* a key that cannot be read is an error, not a key less */
    CHECK(end(q[3]) == 1); CHECK(NOT_THERE(T("e.reg")));
    CHECK(end(q[4]) == 1); CHECK(NOT_THERE(T("f.reg")));
    CHECK(end(q[5]) == 1);
    CHECK(end(q[6]) == 1); CHECK(strstr(out, "\\den\\k2"));
    CHECK(end(q[7]) == 1);
    /* a key deleted between its opening and its listing has no values: no error */
    CHECK(end_ask(q[8], "(Yes/No)?", delete_va) == 0);
    /* a root's own rights are looked at when it is listed, not when it is opened */
    CHECK(!set_access(HKEY_CLASSES_ROOT, NULL, DENIED));
    CHECK(end(start(L"reg query HKCR")) == 1);
    CHECK(!set_access(HKEY_CLASSES_ROOT, NULL, ALLOWED));
}

/* ---- Windows Installer */
static void sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) r = MsiViewExecute(v, 0);
    if (r) { printf("FAIL sql %u: %s\n", r, q); fails++; }
    MsiCloseHandle(v);
}
#define OLD "{11111440-0000-0000-0000-0000000000AA}"   /* the upgrade code */
static void build_package(const char *file)
{
    MSIHANDLE db, si;
    CHECK(!MsiOpenDatabaseA(file, MSIDBOPEN_CREATE, &db));
    sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)");
    sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)");
    sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
    sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    sql(db, "CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)");
    sql(db, "CREATE TABLE `RemoveRegistry` (`RemoveRegistry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveRegistry`)");
    static const char *const props[] = { "'ProductCode', '{11111440-0000-0000-0000-000000000001}'", "'ProductName', 'W1440'", "'ProductVersion', '9.0'", "'ProductLanguage', '1033'", "'Manufacturer', 'T'", "'UpgradeCode', '" OLD "'", "'SecureCustomProperties', 'OLDONES'" };
    for (int i = 0; i < 7; i++) { char q[300]; snprintf(q, 300, "INSERT INTO `Property` (`Property`, `Value`) VALUES (%s)", props[i]); sql(db, q); }
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('C', '{11111440-0000-0000-0000-0000000000C1}', 'TARGETDIR', 0)");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Display`, `Level`, `Attributes`) VALUES ('F', 1, 1, 0)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C')");
    sql(db, "INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `Attributes`, `ActionProperty`) VALUES ('" OLD "', '0.0.0', 258, 'OLDONES')");
    sql(db, "INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', 1, 'Software\\W1440\\msi', '-', 'C')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Fail', 19, 'fails')");
    static const char *const seq[] = { "'CostInitialize', 800", "'FileCost', 900", "'CostFinalize', 1000", "'InstallValidate', 1400", "'InstallInitialize', 1500", "'RemoveRegistryValues', 2600", "'InstallExecute', 6400", "'Fail', 6500", "'InstallFinalize', 6600" };
    for (int i = 0; i < 9; i++) { char q[300]; snprintf(q, 300, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (%s)", seq[i]); sql(db, q); }
    CHECK(!MsiGetSummaryInformationA(db, NULL, 10, &si));
    MsiSummaryInfoSetPropertyA(si, 7, VT_LPSTR, 0, NULL, "Intel;1033"); MsiSummaryInfoSetPropertyA(si, 9, VT_LPSTR, 0, NULL, "{11111440-0000-0000-0000-000000000002}");
    MsiSummaryInfoSetPropertyA(si, 14, VT_I4, 200, NULL, NULL); MsiSummaryInfoSetPropertyA(si, 15, VT_I4, 0, NULL, NULL);
    CHECK(!MsiSummaryInfoPersist(si)); MsiCloseHandle(si);
    CHECK(!MsiDatabaseCommit(db)); MsiCloseHandle(db);
}
static void msi(void)
{
    static const char PKG[] = "C:\\windows\\temp\\w1440.msi";
    static WCHAR deep[400] = BASE L"\\msi\\k000"; static BYTE big[100000]; HKEY k; WCHAR b[400]; DWORD n;
    build_package(PKG);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);

    /* a rollback brings the tree back that the package deleted, whatever other programs do in it: every key, at any depth, all data */
    make_keys(CU, BASE L"\\msi", L"k%03d", 900);
    for (int i = 0; i < 90; i++) wcscat(deep, L"\\d");
    k = make(CU, deep); CHECK(!RegSetValueExW(k, L"deepest", 0, REG_BINARY, big, sizeof big)); RegCloseKey(k);
    storm(CU, BASE L"\\msi", L"a%d");
    CHECK(MsiInstallProductA(PKG, NULL) == ERROR_INSTALL_FAILURE);
    calm();
#define BACK() (memset(seen, 0, sizeof seen), k = make(CU, BASE L"\\msi"), RegCloseKey(k)); for (int i = 0; i < 900; i++) { swprintf(b, 400, BASE L"\\msi\\k%03d", i); if (!RegOpenKeyExW(CU, b, 0, READ_CONTROL, &k)) { see(i); RegCloseKey(k); } } CHECK(!missing(900))
    BACK();
    n = 0; CHECK(!RegGetValueW(CU, deep, L"deepest", RRF_RT_REG_BINARY, NULL, NULL, &n) && n == sizeof big);
    /* a tree with a key that cannot be read could not be restored: it is not deleted */
    put_dword(CU, BASE L"\\msi\\k500", L"v", 1440);
    CHECK(!set_access(CU, BASE L"\\msi\\k500", DENIED));
    CHECK(MsiInstallProductA(PKG, NULL) == ERROR_INSTALL_FAILURE);
    CHECK(!set_access(CU, BASE L"\\msi\\k500", ALLOWED));
    BACK();
    n = 4; DWORD v = 0; CHECK(!RegGetValueW(CU, BASE L"\\msi\\k500", L"v", RRF_RT_REG_DWORD, NULL, &v, &n) && v == 1440);

    /* FindRelatedProducts: the value names below UpgradeCodes are the products' codes, squashed; each one is installed */
    static const WCHAR UP[] = L"Software\\Classes\\Installer\\UpgradeCodes\\044111110000000000000000000000AA", CODE[] = L"0441222200000000000000000000%04d";
    static char list[20000]; MSIHANDLE h;
    for (int i = 0; i < 150; i++) {
        swprintf(b, 400, CODE, i); put_text(LM, UP, b, L"");
        swprintf(b, 400, L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\0441222200000000000000000000%04d\\InstallProperties", i);
        CHECK(!RegCreateKeyExW(LM, b, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL));
        CHECK(!RegSetValueExW(k, L"DisplayVersion", 0, REG_SZ, (const BYTE *)L"1.0.0", 12)); RegCloseKey(k);
    }
    CHECK(!MsiOpenPackageExA(PKG, MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE, &h));
    storm_values(LM, UP, CODE, 0, 150);
    RUNS("FindRelatedProducts")
        MsiSetPropertyA(h, "OLDONES", ""); n = sizeof list;
        bad = MsiDoActionA(h, "FindRelatedProducts") || MsiGetPropertyA(h, "OLDONES", list, &n) || n < 149 * 39 - 1;
    END
    MsiCloseHandle(h);
}

/* ---- crypt32 */
#define CERTS L"Software\\Microsoft\\SystemCertificates"
static BOOL WINAPI store_cb(const void *name, DWORD flags, PCERT_SYSTEM_STORE_INFO info, void *res, void *arg)
{
    (void)flags; (void)info; (void)res; (void)arg;
    if (!wcsncmp(name, L"Zz", 2)) see(_wtoi((const WCHAR *)name + 2));
    return TRUE;
}
static BOOL WINAPI physical_cb(const void *sys, DWORD flags, LPCWSTR name, PCERT_PHYSICAL_STORE_INFO info, void *res, void *arg)
{
    (void)sys; (void)flags; (void)info; (void)res; (void)arg;
    if (name[0] == 'p') see(_wtoi(name + 1));
    return TRUE;
}
static int keyid_wrong; static WORD keyid_run;
static BOOL WINAPI keyid_cb(const CRYPT_HASH_BLOB *id, DWORD flags, void *res, void *arg, DWORD n, DWORD *ids, void **data, DWORD *sizes)
{
    (void)flags; (void)res;
    if (arg) for (DWORD i = 0; i < n; i++) { see(ids[i] - 1000); keyid_wrong |= sizes[i] != 4 || *(DWORD *)data[i] != ids[i]; }
    else if (id->cbData == 4 && id->pbData[0] == 0xF0 && *(UNALIGNED WORD *)(id->pbData + 1) == keyid_run) see(id->pbData[3]);
    return TRUE;
}
__declspec(dllexport) BOOL WINAPI is_mine(HANDLE file, GUID *subject) { (void)file; subject->Data1 = 0x1440; return TRUE; }
static void crypt(void)
{
    WCHAR b[400]; BYTE id[4]; GUID g; DWORD n;
    make_keys(CU, CERTS, L"Zz%02d", 60);
    storm(CU, CERTS, L"0s%d");
    RUNS("CertEnumSystemStore") memset(seen, 0, 60); bad = !CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, store_cb) || missing(60) || twice(60); END
    make_keys(CU, CERTS L"\\Phys1440\\PhysicalStores", L"p%02d", 60);
    storm(CU, CERTS L"\\Phys1440\\PhysicalStores", L"a%d");
    RUNS("CertEnumPhysicalStore") memset(seen, 0, 60); bad = !CertEnumPhysicalStore(L"Phys1440", CERT_SYSTEM_STORE_CURRENT_USER, NULL, physical_cb) || missing(60) || twice(60); END
    CHECK(!set_access(CU, CERTS L"\\Phys1440\\PhysicalStores", DENIED));
    CHECK(!CertEnumPhysicalStore(L"Phys1440", CERT_SYSTEM_STORE_CURRENT_USER, NULL, physical_cb) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!set_access(CU, CERTS L"\\Phys1440\\PhysicalStores", ALLOWED));

    /* key identifiers: read once each, so every run makes new ones */
    storm(CU, CERTS L"\\Keys", L"0A0%d");
    RUNS("key identifiers")
        keyid_run++; memcpy(id + 1, &keyid_run, 2);
        for (int i = 0; i < 100; i++) { swprintf(b, 400, CERTS L"\\Keys\\F0%02X%02X%02X", id[1], id[2], i); RegCloseKey(make(CU, b)); }
        memset(seen, 0, 100); bad = !CryptEnumKeyIdentifierProperties(NULL, 0, 0, NULL, NULL, NULL, keyid_cb) || missing(100) || twice(100);
    END
    RUNS("properties of a key identifier")
        keyid_run++; memcpy(id + 1, &keyid_run, 2); id[0] = 0xF1; id[3] = 0;
        CRYPT_HASH_BLOB kid = { 4, id };
        swprintf(b, 400, CERTS L"\\Keys\\F1%02X%02X00", id[1], id[2]);
        for (DWORD i = 1000; i < 1200; i++) { WCHAR name[20]; swprintf(name, 20, L"Prop_%d", i); put_dword(CU, b, name, i); }
        storm_values(CU, b, L"Prop_%d", 1000, 200);
        memset(seen, 0, 200); bad = !CryptEnumKeyIdentifierProperties(&kid, 0, 0, NULL, NULL, &kid, keyid_cb) || missing(200) > 1 || twice(200) || keyid_wrong;
    END

    /* the SIP that knows the file is the last of the registered ones */
#define SIP L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllIsMyFileType"
    make_keys(LM, SIP, L"{1000%04d-0000-0000-0000-000000000000}", 4);
    put_text(LM, SIP L"\\{FFFF0000-0000-0000-0000-000000000000}", L"Dll", L"notthere.dll"); put_text(LM, SIP L"\\{FFFF0000-0000-0000-0000-000000000000}", L"FuncName", L"x");
    GetModuleFileNameW(NULL, b, 400);
    put_text(LM, SIP L"\\{FFFF1440-0000-0000-0000-000000000000}", L"Dll", b); put_text(LM, SIP L"\\{FFFF1440-0000-0000-0000-000000000000}", L"FuncName", sizeof(void *) == 4 ? L"is_mine@8" : L"is_mine");
    HANDLE f = CreateFileW(L"C:\\windows\\temp\\w1440.sip", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, "nothing that is known", 21, &n, NULL);
    storm(LM, SIP, L"{0000000%d-0000-0000-0000-000000000000}");
    RUNS("CryptSIPRetrieveSubjectGuid") memset(&g, 0, sizeof g); bad = !CryptSIPRetrieveSubjectGuid(L"C:\\windows\\temp\\w1440.sip", f, &g) || g.Data1 != 0x1440; END
    wcscpy(b, SIP L"\\"); for (int i = 0; i < 200; i++) wcscat(b, L"2");
    RegCloseKey(make(LM, b));   /* a longer name than the old buffer had room for ended the list */
    memset(&g, 0, sizeof g); CHECK(CryptSIPRetrieveSubjectGuid(L"C:\\windows\\temp\\w1440.sip", f, &g) && g.Data1 == 0x1440);
    CloseHandle(f);
}

/* ---- media */
static void media(void)
{
    static const GUID X = { 0xFFFF1440, 0, 0, { 1 } }, CAT = { 0xEEEE1440, 0, 0, { 2 } }, LOW = { 0x00001440, 0, 0, { 3 } };
    static const WCHAR MO[] = L"DirectShow\\MediaObjects";
    WCHAR b[400], x[40]; HKEY k; HRESULT hr;
    /* DMOs: taken out of every category; one that a category still names stays registered; all are found */
    StringFromGUID2(&X, x, 40); x[37] = 0;   /* (without braces: x + 1) */
#define ROOT_ HKEY_CLASSES_ROOT
    swprintf(b, 400, L"%ls\\Categories\\z\\%ls", MO, x + 1); RegCloseKey(make(ROOT_, b));
    swprintf(b, 400, L"%ls\\%ls", MO, x + 1); RegCloseKey(make(ROOT_, b));
    storm(ROOT_, L"DirectShow\\MediaObjects\\Categories", L"0%d");
    RUNS("DMOUnregister of another category") DMOUnregister(&X, &LOW); if (RegOpenKeyExW(ROOT_, b, 0, KEY_READ, &k)) bad = 1; else RegCloseKey(k); END
    CHECK(!set_access(ROOT_, L"DirectShow\\MediaObjects\\Categories\\z", DENIED));   /* it may name the DMO */
    CHECK(DMOUnregister(&X, &LOW) == S_FALSE); CHECK(!RegOpenKeyExW(ROOT_, b, 0, KEY_READ, &k)); RegCloseKey(k);
    CHECK(!set_access(ROOT_, L"DirectShow\\MediaObjects\\Categories\\z", ALLOWED));
    RegDeleteTreeW(ROOT_, L"DirectShow\\MediaObjects\\Categories\\z");
    make_keys(ROOT_, L"DirectShow\\MediaObjects\\Categories", L"k%02d", 60);
    storm(ROOT_, L"DirectShow\\MediaObjects\\Categories", L"0%d");
    RUNS("DMOUnregister of all categories")
        for (int i = 0; i < 60; i++) { swprintf(b, 400, L"%ls\\Categories\\k%02d\\%ls", MO, i, x + 1); RegCloseKey(make(ROOT_, b)); }
        swprintf(b, 400, L"%ls\\%ls", MO, x + 1); RegCloseKey(make(ROOT_, b));
        bad = DMOUnregister(&X, &NIL) != S_OK;
        for (int i = 0; i < 60; i++) { swprintf(b, 400, L"%ls\\Categories\\k%02d\\%ls", MO, i, x + 1); if (!RegOpenKeyExW(ROOT_, b, 0, KEY_READ, &k)) { bad = 1; RegCloseKey(k); } }
    END
    make_keys(ROOT_, MO, L"1440%04d-0000-0000-0000-000000000000", 60);
    storm(ROOT_, MO, L"0000000%d-0000-0000-0000-000000000000");
    RUNS("DMOEnum")
        IEnumDMO *e = NULL; CLSID c; WCHAR *name; DWORD got;
        memset(seen, 0, 60); bad = DMOEnum(&NIL, DMO_ENUMF_INCLUDE_KEYED, 0, NULL, 0, NULL, &e) != S_OK;
        while (!bad && IEnumDMO_Next(e, 1, &c, &name, &got) == S_OK) { WCHAR t[40]; StringFromGUID2(&c, t, 40); t[9] = 0; if (!wcsncmp(t + 1, L"1440", 4)) see(_wtoi(t + 5)); CoTaskMemFree(name); }
        if (e) IEnumDMO_Release(e);
        bad |= missing(60) || twice(60);
    END

    /* Media Foundation transforms */
#define MFT L"Software\\Classes\\MediaFoundation\\Transforms"
    StringFromGUID2(&CAT, x, 40);
    swprintf(b, 400, MFT L"\\Categories\\%ls", x);
    make_keys(LM, MFT, L"{1440%04d-0000-0000-0000-000000000000}", 60); make_keys(LM, b, L"{1440%04d-0000-0000-0000-000000000000}", 60);
    storm(LM, b, L"{0000000%d-0000-0000-0000-000000000000}");
    RUNS("MFTEnumEx")
        IMFActivate **a = NULL; UINT32 n = 0;
        memset(seen, 0, 60); bad = MFTEnumEx(CAT, MFT_ENUM_FLAG_SYNCMFT, NULL, NULL, &a, &n) != S_OK;
        for (UINT32 i = 0; i < n; i++) { GUID c = { 0 }; WCHAR t[40]; IMFActivate_GetGUID(a[i], &MFT_TRANSFORM_CLSID_Attribute, &c); StringFromGUID2(&c, t, 40); t[9] = 0; if (!wcsncmp(t + 1, L"1440", 4)) see(_wtoi(t + 5)); IMFActivate_Release(a[i]); }
        CoTaskMemFree(a);
        bad |= missing(60) || twice(60);
    END

    /* DirectShow filters of a category (more than 256 of them) */
    ICreateDevEnum *dev = NULL; IBindCtx *bc;
    swprintf(b, 400, L"CLSID\\%ls\\Instance", x);
    make_keys(ROOT_, b, L"z%03d", 300);
    CHECK((hr = CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&dev)) == S_OK);
    CreateBindCtx(0, &bc);
    storm(ROOT_, b, L"0%d");
    RUNS("ICreateDevEnum")
        IEnumMoniker *e = NULL; IMoniker *m; WCHAR *name;
        memset(seen, 0, 300); bad = ICreateDevEnum_CreateClassEnumerator(dev, &CAT, &e, 0) != S_OK;
        while (!bad && IEnumMoniker_Next(e, 1, &m, NULL) == S_OK) {
            if (IMoniker_GetDisplayName(m, bc, NULL, &name) == S_OK) { WCHAR *p = wcsrchr(name, '\\'); if (p && p[1] == 'z') see(_wtoi(p + 2)); CoTaskMemFree(name); }
            IMoniker_Release(m);
        }
        if (e) IEnumMoniker_Release(e);
        bad |= missing(300) || twice(300);
    END
    IBindCtx_Release(bc); ICreateDevEnum_Release(dev);
}

/* ---- COM: classes of a category, type libraries */
static void com(void)
{
    static const GUID CAT = { 0xCCCC1440, 0, 0, { 4 } }, LIB = { 0xDDDD1440, 0, 0, { 5 } };
    WCHAR b[400], x[40]; ICatInformation *ci = NULL; BSTR s; CLSID last;
    StringFromGUID2(&CAT, x, 40);
    for (int i = 0; i < 200; i++) { swprintf(b, 400, L"Software\\Classes\\CLSID\\{FFFF%04d-0000-0000-0000-000000000000}\\Implemented Categories\\%ls", i, x); RegCloseKey(make(CU, b)); }
    CHECK(CoCreateInstance(&CLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ICatInformation, (void **)&ci) == S_OK);
    storm(CU, L"Software\\Classes\\CLSID", L"{0000000%d-0000-0000-0000-000000000000}");
    RUNS("EnumClassesOfCategories")
        IEnumGUID *e = NULL; CLSID c;
        memset(seen, 0, 200); bad = ICatInformation_EnumClassesOfCategories(ci, 1, (CATID *)&CAT, (ULONG)-1, NULL, &e) != S_OK;
        while (!bad && IEnumGUID_Next(e, 1, &c, NULL) == S_OK) { WCHAR t[40]; StringFromGUID2(&c, t, 40); t[9] = 0; see(_wtoi(t + 5)); }
        if (e) IEnumGUID_Release(e);
        bad |= missing(200) || twice(200);
    END
    /* what a class requires cannot be read: it is not offered */
    CLSIDFromString(L"{FFFF0000-0000-0000-0000-000000000000}", &last);
    swprintf(b, 400, L"Software\\Classes\\CLSID\\{FFFF0000-0000-0000-0000-000000000000}\\Required Categories\\%ls", x); RegCloseKey(make(CU, b));
    *wcsrchr(b, '\\') = 0;
    CHECK(ICatInformation_IsClassOfCategories(ci, &last, 1, (CATID *)&CAT, 1, (CATID *)&CAT) == S_OK);
    CHECK(!set_access(CU, b, DENIED));
    CHECK(ICatInformation_IsClassOfCategories(ci, &last, 1, (CATID *)&CAT, 1, (CATID *)&CAT) == S_FALSE);
    CHECK(!set_access(CU, b, ALLOWED));
    ICatInformation_Release(ci);

    StringFromGUID2(&LIB, x, 40);
    swprintf(b, 400, L"Software\\Classes\\TypeLib\\%ls", x);
    make_keys(CU, b, L"1.%d", 60);
    wcscat(b, L"\\1.ff\\0\\win"); wcscat(b, sizeof(void *) == 8 ? L"64" : L"32");
    put_text(CU, b, NULL, L"C:\\last.tlb");
    swprintf(b, 400, L"Software\\Classes\\TypeLib\\%ls", x);
    storm(CU, b, L"0.%d");
    RUNS("QueryPathOfRegTypeLib") s = NULL; bad = QueryPathOfRegTypeLib(&LIB, 1, 0xff, 0, &s) != S_OK || !s; SysFreeString(s); END
    wcscat(b, L"\\1."); for (int i = 0; i < 80; i++) wcscat(b, L"0");
    RegCloseKey(make(CU, b));   /* a longer name than the old buffer had room for ended the list */
    s = NULL; CHECK(QueryPathOfRegTypeLib(&LIB, 1, 0xff, 0, &s) == S_OK && s); SysFreeString(s);
}

/* ---- WMI: StdRegProv */
static HRESULT reg_method(IWbemServices *svc, const WCHAR *method, const WCHAR *key, VARIANT *names, DWORD *rc)
{
    BSTR cls = SysAllocString(L"StdRegProv"), m = SysAllocString(method); VARIANT v;
    IWbemClassObject *c = NULL, *in = NULL, *args = NULL, *res = NULL;
    HRESULT hr = IWbemServices_GetObject(svc, cls, 0, NULL, &c, NULL);
    VariantInit(names); *rc = 0xDEAD;
    if (!hr) hr = IWbemClassObject_GetMethod(c, method, 0, &in, NULL);
    if (!hr) hr = IWbemClassObject_SpawnInstance(in, 0, &args);
    if (!hr) {
        V_VT(&v) = VT_I4; V_I4(&v) = (LONG)0x80000001; IWbemClassObject_Put(args, L"hDefKey", 0, &v, 0);
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(key); IWbemClassObject_Put(args, L"sSubKeyName", 0, &v, 0); VariantClear(&v);
        hr = IWbemServices_ExecMethod(svc, cls, m, 0, NULL, args, &res, NULL);
    }
    if (!hr) { IWbemClassObject_Get(res, L"ReturnValue", 0, &v, NULL, NULL); *rc = V_UI4(&v); hr = IWbemClassObject_Get(res, L"sNames", 0, names, NULL, NULL); }
    if (res) IWbemClassObject_Release(res);
    if (args) IWbemClassObject_Release(args);
    if (in) IWbemClassObject_Release(in);
    if (c) IWbemClassObject_Release(c);
    SysFreeString(cls); SysFreeString(m);
    return hr;
}
static void see_names(VARIANT *v)
{
    BSTR *d; LONG hi = -1;
    memset(seen, 0, sizeof seen);
    if (V_VT(v) == (VT_ARRAY | VT_BSTR)) {
        SafeArrayGetUBound(V_ARRAY(v), 1, &hi); SafeArrayAccessData(V_ARRAY(v), (void **)&d);
        for (LONG i = 0; i <= hi; i++) if (d[i][0] == 'k' || d[i][0] == 'v') see(_wtoi(d[i] + 1));
        SafeArrayUnaccessData(V_ARRAY(v));
    }
    VariantClear(v);
}
static void wmi(void)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL; VARIANT v; DWORD rc; WCHAR b[40];
    BSTR ns = SysAllocString(L"root\\default");
    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK);
    CHECK(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK);
    make_keys(CU, BASE L"\\wmi", L"k%03d", 300);
    storm(CU, BASE L"\\wmi", L"a%d");
    RUNS("StdRegProv.EnumKey") bad = reg_method(svc, L"EnumKey", BASE L"\\wmi", &v, &rc) || rc; see_names(&v); bad |= missing(300) || twice(300); END
    for (int i = 0; i < 300; i++) { swprintf(b, 40, L"v%03d", i); put_dword(CU, BASE L"\\wmiv", b, i); }
    storm_values(CU, BASE L"\\wmiv", L"v%03d", 0, 300);
    RUNS("StdRegProv.EnumValues") bad = reg_method(svc, L"EnumValues", BASE L"\\wmiv", &v, &rc) || rc; see_names(&v); bad |= missing(300) > 1 || twice(300); END
    IWbemServices_Release(svc); IWbemLocator_Release(loc); SysFreeString(ns);
}

/* ---- event logs, account rights, firewall rules, packages */
static void eventlog(void)
{
#define LOGS L"SYSTEM\\CurrentControlSet\\Services\\EventLog"
    const WCHAR *text = L"x"; DWORD n = 0; HKEY k = make(LM, LOGS);
    RegCloseKey(make(LM, LOGS L"\\ZLog1440\\ZSource1440"));
    HANDLE h = RegisterEventSourceW(NULL, L"ZSource1440");
    for (int i = 0; i < 7; i++) CHECK(ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, &text, NULL));
    DeregisterEventSource(h);
    /* (the old loop was at its slowest where its list grew, after 1024 logs: there the one looked for is) */
    RegQueryInfoKeyW(k, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL); RegCloseKey(k);
    make_keys(LM, LOGS, L"T%04d", 1023 - n);
    storm(LM, LOGS, L"0log%d");
    RUNS("the event log of a name") h = OpenEventLogW(NULL, L"ZLog1440"); bad = !GetNumberOfEventLogRecords(h, &n) || n != 7; CloseEventLog(h); END
}
static void rights(void)
{
    LSA_OBJECT_ATTRIBUTES oa = { sizeof oa }; LSA_HANDLE pol; LSA_ENUMERATION_INFORMATION *e; ULONG n; WCHAR b[60]; PSID sid;
    static WCHAR R[] = L"SeRemoteInteractiveLogonRight"; LSA_UNICODE_STRING right = { sizeof R - 2, sizeof R, R };
    CHECK(!LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &pol));
    for (int i = 0; i < 60; i++) { swprintf(b, 60, L"S-1-5-21-1-2-3-%d", 1000 + i); ConvertStringSidToSidW(b, &sid); CHECK(!LsaAddAccountRights(pol, sid, &right, 1)); LocalFree(sid); }
    storm(LM, L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\AccountRights", L"S-0-%d");
    RUNS("LsaEnumerateAccountsWithUserRight")
        memset(seen, 0, 60); n = 0; e = NULL; bad = LsaEnumerateAccountsWithUserRight(pol, &right, (void **)&e, &n) != 0;
        for (ULONG i = 0; i < n; i++) if (*GetSidSubAuthorityCount(e[i].Sid) == 5) see(*GetSidSubAuthority(e[i].Sid, 4) - 1000);
        LsaFreeMemory(e); bad |= missing(60) || twice(60);
    END
    LsaClose(pol);
}
#define RULES L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
static int firewall_process(void)   /* the rules are read once per process */
{
    INetFwPolicy2 *p = NULL; INetFwRules *r = NULL; INetFwRule *one; WCHAR b[40]; LONG count = 0; IUnknown *unk = NULL; IEnumVARIANT *e; VARIANT v;
    CoInitialize(NULL);
    if (CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p) || INetFwPolicy2_get_Rules(p, &r)) return 9;
    for (int i = 0; i < 600; i++) { swprintf(b, 40, L"rule%03d", i); BSTR s = SysAllocString(b); if (!INetFwRules_Item(r, s, &one)) INetFwRule_Release(one); else count++; SysFreeString(s); }
    if (count > 1) return 1;   /* missing */
    if (INetFwRules_get__NewEnum(r, &unk) || IUnknown_QueryInterface(unk, &IID_IEnumVARIANT, (void **)&e)) return 8;
    for (VariantInit(&v); IEnumVARIANT_Next(e, 1, &v, NULL) == S_OK; VariantClear(&v)) {
        BSTR s = NULL;
        if (IDispatch_QueryInterface(V_DISPATCH(&v), &IID_INetFwRule, (void **)&one)) return 7;
        INetFwRule_get_Name(one, &s); if (s && !wcsncmp(s, L"rule", 4)) see(_wtoi(s + 4));
        SysFreeString(s); INetFwRule_Release(one);
    }
    return missing(600) > 1 ? 1 : twice(600) ? 2 : 0;
}
static void firewall(void)
{
    WCHAR b[100], self[MAX_PATH], line[MAX_PATH + 20];
    for (int i = 0; i < 600; i++) { WCHAR name[20]; swprintf(name, 20, L"r%03d", i); swprintf(b, 100, L"v2.30|Action=Allow|Active=TRUE|Dir=In|Name=rule%03d|", i); put_text(LM, RULES, name, b); }
    GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(line, MAX_PATH + 20, L"\"%ls\" firewall", self);
    storm_values(LM, RULES, L"r%03d", 0, 600);
    CHECK(end(start(line)) == 0);
    calm();
}
static void packages(void)
{
#define REPO L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages"
#define FULL L"T1440_1.0.0.1_x64__8wekyb3d8bbwe"
    typedef LONG (WINAPI *by_family_t)(const WCHAR *, UINT32 *, WCHAR **, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *find_t)(const WCHAR *, UINT32, UINT32 *, WCHAR **, UINT32 *, WCHAR *, UINT32 *);
    typedef LONG (WINAPI *open_t)(const WCHAR *, UINT32, void **);
    typedef LONG (WINAPI *apps_t)(void *, UINT32 *, BYTE *, UINT32 *);
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    by_family_t by_family = (by_family_t)(void *)GetProcAddress(kb, "GetPackagesByPackageFamily");
    find_t find = (find_t)(void *)GetProcAddress(kb, "FindPackagesByPackageFamily");
    open_t open = (open_t)(void *)GetProcAddress(kb, "OpenPackageInfoByFullName");
    apps_t apps = (apps_t)(void *)GetProcAddress(kb, "GetPackageApplicationIds");
    static WCHAR *names[200], buf[20000]; static UINT32 props[200]; UINT32 n, len; void *ref = NULL;
    make_keys(LM, REPO, L"T1440_1.0.0.%d_x64__8wekyb3d8bbwe", 60);
    storm(LM, REPO, L"0%d");
    RUNS("GetPackagesByPackageFamily") n = 200; len = 20000; bad = by_family(L"T1440_8wekyb3d8bbwe", &n, names, &len, buf) || n != 60; END
    storm(LM, REPO, L"0%d");
    RUNS("FindPackagesByPackageFamily") n = 200; len = 20000; bad = find(L"T1440_8wekyb3d8bbwe", 0x10, &n, names, &len, buf, props) || n != 60; END
    put_text(LM, REPO L"\\" FULL, L"Path", L"C:\\windows");
    make_keys(LM, REPO L"\\" FULL L"\\Applications", L"App%02d", 60);
    CHECK(!open(FULL, 0, &ref));
    storm(LM, REPO L"\\" FULL L"\\Applications", L"0 %d");   /* (not an application's name) */
    RUNS("GetPackageApplicationIds") n = 0; len = sizeof buf; bad = apps(ref, &len, (BYTE *)buf, &n) || n != 60; END
}

/* ---- HKCU\Environment, read when a program is started from Linux: the storm runs until DIR\stop is there */
static int env_storm(const char *dir)
{
    char f[MAX_PATH]; WCHAR b[40], self[MAX_PATH], line[MAX_PATH + 20]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    for (int i = 0; i < 600; i++) { swprintf(b, 40, L"TT1440_%03d", i); put_text(CU, L"Environment", b, L"value"); }
    map_order();
    GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(line, MAX_PATH + 20, L"\"%ls\" churn", self);
    if (!CreateProcessW(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 1;
    churner = pi.hProcess; order->done[1] = 1;   /* (no thread here) */
    storm_values(CU, L"Environment", L"TT1440_%03d", 0, 600);
    snprintf(f, MAX_PATH, "%s\\ready", dir); CloseHandle(CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    snprintf(f, MAX_PATH, "%s\\stop", dir);
    for (int i = 0; i < 1000 && GetFileAttributesA(f) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    give(QUIT, NULL, NULL, NULL, 0, 0);
    return WaitForSingleObject(churner, 5000) != WAIT_OBJECT_0;
}
static int env_check(void)
{
    for (int i = 0; i < 600; i++) { char b[40], v[20]; snprintf(b, 40, "TT1440_%03d", i); if (GetEnvironmentVariableA(b, v, 20) == 5 && !strcmp(v, "value")) see(i); }
    if (missing(600) > 1) { printf("FAIL environment: %d variables missing\n", missing(600)); return 1; }
    puts("ENVIRONMENT OK");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } places[] = { { "zonemap", zonemap }, { "treeset", treeset }, { "regexe", regexe }, { "msi", msi }, { "crypt", crypt },
        { "media", media }, { "com", com }, { "wmi", wmi }, { "eventlog", eventlog }, { "rights", rights }, { "firewall", firewall }, { "packages", packages } };
    WCHAR self[MAX_PATH], line[MAX_PATH + 20]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "churn")) { map_order(); return churn(NULL); }
    if (argc > 1 && !strcmp(argv[1], "firewall")) return firewall_process();
    if (argc > 1 && !strcmp(argv[1], "envcheck")) return env_check();
    if (argc > 2 && !strcmp(argv[1], "envstorm")) return env_storm(argv[2]);
    map_order();
    CoInitialize(NULL);
    GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(line, MAX_PATH + 20, L"\"%ls\" churn", self);
    CHECK(CreateProcessW(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    churner = pi.hProcess;
    CloseHandle(CreateThread(NULL, 0, churn, order, 0, NULL));
    for (size_t i = 0; i < sizeof places / sizeof *places; i++) {
        int asked = argc < 2;
        for (int j = 1; j < argc; j++) asked |= !strcmp(argv[j], places[i].name);
        if (!asked) continue;
        ULONGLONG t = GetTickCount64();
        places[i].run();
        if (argc > 1 || GetEnvironmentVariableA("W1440_TIMES", NULL, 0)) printf("%s: %d ms\n", places[i].name, (int)(GetTickCount64() - t));
    }
    give(QUIT, NULL, NULL, NULL, 0, 0);
    CHECK(WaitForSingleObject(churner, 5000) == WAIT_OBJECT_0);
    if (fails) { printf("%d failed\n", fails); return 1; }
    puts("TEST_REG_LISTS_1440 OK");
    return 0;
}
