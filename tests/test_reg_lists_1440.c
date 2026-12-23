/* Wave 1440: lists of registry keys and values are read in one piece (tt_reg_list_keys, tt_reg_list_values). Bug: about 25 places
 * read them with an index that counts up, one call per entry; when another process deleted a key or value before the index, the next
 * entry was skipped, when it added one, an entry came twice: a restricted site became an Internet one for the life of the process,
 * reg export wrote a backup without a key and said 0, a Windows Installer rollback lost what it had skipped, TreeSetNamedSecurityInfo
 * left a subkey with its old rights and returned success. Nothing is deleted or written anew because a list could not be read.
 * A second process creates and deletes entries before the ones each function must list: these must all be there, once, in every run.
 * Values are listed in the order they were made in, so there the second process deletes them in turn and makes each one again: at
 * any moment at most one is missing and none is there twice.
 *   (no argument)          everything
 *   PLACE...               only those places
 *   churn | firewall       the second process; a process that loads the firewall rules
 *   unsaved-make | unsaved | unsaved-check   trees for a prefix that is then read-only; what deletes them there; what is left
 *   unread                 with a system.reg that cannot be read
 *   heldlock DIR [new]     another program keeps the lock of HKLM for a while (files in DIR say when); new: then a third one makes a
 *                          change (newvalue), and a fourth has the lock for a moment when it is read
 *   unread-user            with a user.reg that cannot be read
 *   oddlink                user.reg has a link, HKCU\Software\W1440\msi\odd, that cannot be made again
 *   envstorm DIR | envcheck   HKCU\Environment, read when a program is started from Linux (run_tests.sh) */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include "own_prefix.h"
#include <windows.h>
#include <winternl.h>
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
#include <setupapi.h>
#include <netfw.h>
#include <ntsecapi.h>
#include <shlwapi.h>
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
struct order { volatile LONG seq, done[2], changes; int kind, first, n; ULONG_PTR root; WCHAR path[300], fmt[100]; };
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
                    InterlockedExchangeAdd(&order->changes, 6);
                    for (int j = me * 3; j < me * 3 + 3 && !r; j++) { swprintf(name, 120, o.fmt, j); if (!(r = RegCreateKeyExW(k, name, 0, NULL, 0, KEY_READ, NULL, &s, NULL))) RegCloseKey(s); }
                    for (int j = me * 3; j < me * 3 + 3; j++) { swprintf(name, 120, o.fmt, j); RegDeleteKeyW(k, name); }
                } else {
                    BYTE d[1000]; DWORD t, size = sizeof d;
                    InterlockedExchangeAdd(&order->changes, 2);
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
/* runs the block until the others have made n changes (at most 1.5 s) or a run was wrong (it sets bad) */
#define RUNS_N(place, n) { int runs = 0; int bad = 0; const char *pl = place; order->changes = 0; for (ULONGLONG stop = GetTickCount64() + 1500; !bad && (!runs || (order->changes < (n) && GetTickCount64() < stop)); runs++) {
#define RUNS(place) RUNS_N(place, 800)
#define END } calm(); if (!order->changes) { printf("FAIL %s: nothing changed meanwhile\n", pl); fails++; } if (bad) { printf("FAIL %s: wrong in run %d\n", pl, runs); fails++; } }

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
/* nobody may read a key for a while (the descriptor of Windows sweep156, "denied") */
struct denied { HKEY k; BYTE old[2000]; };
static void deny_as(struct denied *d, const WCHAR *path, const WCHAR *sddl)
{
    DWORD n = sizeof d->old; PSECURITY_DESCRIPTOR sd;
    CHECK(!RegOpenKeyExW(CU, path, 0, READ_CONTROL | WRITE_DAC, &d->k)); CHECK(!RegGetKeySecurity(d->k, DACL_SECURITY_INFORMATION, d->old, &n));
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL);
    CHECK(!RegSetKeySecurity(d->k, DACL_SECURITY_INFORMATION, sd)); LocalFree(sd);
}
static void deny(struct denied *d, const WCHAR *path) { deny_as(d, path, L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)"); }
static void allow(struct denied *d) { CHECK(!RegSetKeySecurity(d->k, DACL_SECURITY_INFORMATION, d->old)); RegCloseKey(d->k); }
/* the tokens of that sweep's rows, and one of Low integrity */
enum { NORMAL, ANONYMOUS, RESTRICTED, IDENTIFICATION, LOW };
static void become(int who)
{
    HANDLE t, l; BYTE code[SECURITY_MAX_SID_SIZE]; SID_AND_ATTRIBUTES only = { code, 0 }; DWORD n = sizeof code;
    if (who == ANONYMOUS) CHECK(ImpersonateAnonymousToken(GetCurrentThread()));
    if (who == IDENTIFICATION) CHECK(ImpersonateSelf(SecurityIdentification));
    if (who == LOW) {
        SID low = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_LOW_RID } }; TOKEN_MANDATORY_LABEL label = { { &low, SE_GROUP_INTEGRITY } };
        CHECK(ImpersonateSelf(SecurityImpersonation)); CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &t));
        CHECK(SetTokenInformation(t, TokenIntegrityLevel, &label, sizeof label)); CloseHandle(t);
    }
    if (who != RESTRICTED) return;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t));
    /* (the sweep's token had no restricting SID; Titania takes WRITE_RESTRICTED for nothing yet. RESTRICTED CODE may read the
     * user's keys and not write them, so this token is refused the same) */
    CHECK(CreateWellKnownSid(WinRestrictedCodeSid, NULL, code, &n));
    CHECK(CreateRestrictedToken(t, WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, &only, &l)); CHECK(ImpersonateLoggedOnUser(l));
    CloseHandle(t); CloseHandle(l);
}
/* which of n numbered things were seen, and how often */
static BYTE seen[8192];
static void see(int i) { if (i >= 0 && i < (int)sizeof seen) seen[i]++; }
static int missing(int n) { int m = 0; for (int i = 0; i < n; i++) m += !seen[i]; return m; }
static int twice(int n) { int m = 0; for (int i = 0; i < n; i++) m += seen[i] > 1; return m; }

/* console programs, also several at a time: end() gives the exit code, and out holds what it wrote. ask: what it must write
 * before before_answer runs and "y" is sent */
static char out[32000000];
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
    static WCHAR t[32000000]; DWORD n = 0;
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
/* the ids of a token; a token with ids to come: LUIDs of a process are counted up */
static TOKEN_STATISTICS ids_of(HANDLE t) { TOKEN_STATISTICS s = { 0 }; DWORD n; CHECK(GetTokenInformation(t, TokenStatistics, &s, sizeof s, &n)); return s; }
static DWORD use_ids(DWORD to) { LUID l = { 0 }; while (l.LowPart < to) CHECK(!((LONG (WINAPI *)(LUID *))GetProcAddress(GetModuleHandleW(L"ntdll"), "NtAllocateLocallyUniqueId"))(&l)); return l.LowPart; }
static void set_low(HANDLE t)
{
    TOKEN_MANDATORY_LABEL il = { { NULL, SE_GROUP_INTEGRITY } }; CHECK(ConvertStringSidToSidW(L"S-1-16-4096", &il.Label.Sid));
    CHECK(SetTokenInformation(t, TokenIntegrityLevel, &il, sizeof il)); LocalFree(il.Label.Sid);
}
static HANDLE token_with_ids(DWORD id, DWORD modified, BOOL low)
{
    HANDLE p, t = NULL; TOKEN_PRIVILEGES tp = { 1, { { { 23 /* SeChangeNotifyPrivilege */, 0 }, 0 } } };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p)); use_ids(id - 1);
    CHECK(DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &t)); CloseHandle(p);
    if (low) set_low(t);
    use_ids(modified - 1); CHECK(AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL));
    return t;
}
/* the other process: a Low token with those ids, handed to the first one; its handle there is the exit code */
static DWORD lend_token(DWORD to, DWORD id, DWORD modified)
{
    HANDLE p = OpenProcess(PROCESS_DUP_HANDLE, FALSE, to), h = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), token_with_ids(id, modified, TRUE), p, &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
    return fails ? 0 : (DWORD)(ULONG_PTR)h;
}

static void put_link(HKEY root, const WCHAR *path, const WCHAR *to);
static BOOL drop_link(HKEY root, const WCHAR *path);
static WCHAR *user_sid(void);
static void zonemap(void)
{
#define IE L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    static const WCHAR DOM[] = IE L"\\ZoneMap\\Domains";
    IInternetSecurityManager *sm = NULL; WCHAR b[300]; DWORD z;
    for (int i = 0; i < 200; i++) { swprintf(b, 300, L"%ls\\tt%03d.invalid", DOM, i); put_dword(CU, b, L"*", 4); }
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK);
#define RELOAD() (IInternetSecurityManager_SetZoneMapping(sm, 2, L"http://reload.invalid", 0), IInternetSecurityManager_SetZoneMapping(sm, 2, L"http://reload.invalid", 1))
#define ZONE(u) (z = 99, IInternetSecurityManager_MapUrlToZone(sm, u, &z, 0), z)
    storm(CU, DOM, L"0%d.invalid");
    RUNS("zone map: a restricted site") RELOAD(); for (int i = 0; i < 200; i++) { swprintf(b, 300, L"http://tt%03d.invalid/", i); bad |= ZONE(b) != 4; } END
    /* what cannot be read counts as not there (Win11 26100) and is read as soon as it can be */
    swprintf(b, 300, L"%ls\\den.invalid", DOM); put_dword(CU, b, L"*", 2);
    CHECK(!set_access(CU, b, DENIED)); RELOAD();
    CHECK(ZONE(L"http://den.invalid/") == 3); CHECK(ZONE(L"http://www.den.invalid/") == 3); CHECK(ZONE(L"http://tt000.invalid/") == 4);
    CHECK(!set_access(CU, b, ALLOWED));
    CHECK(ZONE(L"http://den.invalid/") == 2);
    swprintf(b, 300, L"%ls\\par.invalid\\kid", DOM); put_dword(CU, b, L"*", 2);
    CHECK(!set_access(CU, b, DENIED)); RELOAD();
    CHECK(ZONE(L"http://kid.par.invalid/") == 3); CHECK(ZONE(L"http://other.par.invalid/") == 3);
    CHECK(!set_access(CU, b, ALLOWED));
    CHECK(ZONE(L"http://kid.par.invalid/") == 2);
    CHECK(!set_access(CU, DOM, DENIED)); RELOAD();
    CHECK(ZONE(L"http://den.invalid/") == 3);
    CHECK(!set_access(CU, DOM, ALLOWED));
    CHECK(ZONE(L"http://free.invalid/") == 3); CHECK(ZONE(L"http://den.invalid/") == 2);
    IInternetSecurityManager_Release(sm);
    /* Win11 26100, q1440.zone.MapUrlToZone.*: a mapped host, another one, localhost, a file. The first look-up of the map is made
     * with the row's rights, and it is the map of the process: the mapped host is known as such to every token */
    static const struct { const char *row; const WCHAR *key; int who; DWORD z[4]; } rows[] = {
        { "normal", NULL, NORMAL, { 2, 3, 1, 0 } }, { "domain_key_denied", IE L"\\ZoneMap\\Domains\\zone1440b.example", NORMAL, { 3, 3, 1, 0 } },
        { "Domains_denied", IE L"\\ZoneMap\\Domains", NORMAL, { 3, 3, 1, 0 } }, { "ZoneMap_denied", IE L"\\ZoneMap", NORMAL, { 3, 3, 3, 0 } },
        { "anonymous", NULL, ANONYMOUS, { ~0u, ~0u, ~0u, 0 } }, { "restricted_token", NULL, RESTRICTED, { 3, 3, 3, 0 } },
        { "identification_level", NULL, IDENTIFICATION, { ~0u, ~0u, ~0u, 0 } }, { "Zones_denied", IE L"\\Zones", NORMAL, { ~0u, 3, 1, 0 } },
        { "normal again", NULL, NORMAL, { 2, 3, 1, 0 } },
        { "ZoneMap_write_denied", IE L"\\ZoneMap", NORMAL, { 3, 3, 3, 0 } }, { "low_integrity", NULL, LOW, { 3, 3, 3, 0 } } };
    static const WCHAR *const url[] = { L"http://zone1440b.example/", L"http://other1440.example/", L"http://localhost/", L"file:///C:/x.htm" };
    put_dword(CU, IE L"\\ZoneMap\\Domains\\zone1440b.example", L"http", 2);
    for (int i = 0; i < 11; i++) {
        struct denied d;
        if (rows[i].key) deny_as(&d, rows[i].key, i == 9 ? L"D:P(D;;0x6;;;WD)(A;;KA;;;WD)" : L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)");
        CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK); RELOAD(); IInternetSecurityManager_Release(sm);
        become(rows[i].who);
        CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK);
        for (int j = 0; j < 4; j++) {
            HRESULT hr = (z = 99, IInternetSecurityManager_MapUrlToZone(sm, url[j], &z, 0)), want = !j && rows[i].z[0] == ~0u ? E_UNEXPECTED : S_OK;
            if (hr != want || z != rows[i].z[j]) { printf("FAIL zone.MapUrlToZone.%s: %ls gives %#lx, zone %ld\n", rows[i].row, url[j], hr, z); fails++; }
        }
        RevertToSelf();
        /* q1440.zone.GetSecurityId.*, .ProcessUrlAction_1400.*, .MapUrlToZoneEx2.*: the policies and the zone of a mapped host need Zones;
         * without the Internet Settings nothing has a security id */
        RELOAD(); ZONE(L"http://load.invalid/"); become(rows[i].who);
        for (int j = 0; j < 4; j++) {
            BYTE id[200]; DWORD n = sizeof id, pol = 99, z2 = 99, ie = 99, fl = 99; WCHAR *mapped = (WCHAR *)L""; IInternetSecurityManagerEx2 *sm2 = NULL; IUri *uri = NULL;
            HRESULT h1 = IInternetSecurityManager_GetSecurityId(sm, url[j], id, &n, 0), h2 = IInternetSecurityManager_ProcessUrlAction(sm, url[j], URLACTION_SCRIPT_RUN, (BYTE *)&pol, 4, NULL, 0, PUAF_NOUI, 0);
            CHECK(CreateUri(url[j], 0, 0, &uri) == S_OK); CHECK(IInternetSecurityManager_QueryInterface(sm, &IID_IInternetSecurityManagerEx2, (void **)&sm2) == S_OK);
            HRESULT h3 = IInternetSecurityManagerEx2_MapUrlToZoneEx2(sm2, uri, &z2, 0, &mapped, &fl);
            IInternetSecurityManagerEx2_Release(sm2); IUri_Release(uri);
            if (!h1) memcpy(&ie, id + n - 4, 4);
            const DWORD want = rows[i].z[j]; const BOOL none = rows[i].who == ANONYMOUS || rows[i].who == IDENTIFICATION, no = none || i == 7;
            const HRESULT w1 = none ? j == 3 ? E_UNEXPECTED : E_INVALIDARG : no && !j ? E_UNEXPECTED : S_OK, w2 = no ? j ? E_INVALIDARG : E_UNEXPECTED : S_OK, w3 = no && !j ? E_UNEXPECTED : S_OK;
            if (h1 != w1 || ie != (w1 ? 99 : want) || (w1 && n != sizeof id) || h2 != w2 || pol != (no ? URLPOLICY_DISALLOW : 0) || h3 != w3 || z2 != want || mapped || fl != (want == ~0u ? 0 : 0x80000000)) {
                printf("FAIL %s: %ls: GetSecurityId %#lx, zone %ld; ProcessUrlAction %#lx, %ld; MapUrlToZoneEx2 %#lx, zone %ld, %p, %#lx\n", rows[i].row, url[j], h1, ie, h2, pol, h3, z2, (void *)mapped, fl); fails++;
            }
        }
        RevertToSelf();
        IInternetSecurityManager_Release(sm);
        if (rows[i].key) allow(&d);
    }
    /* a thread that impersonates sees another token and a changed right at once */
    struct denied d;
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK); RELOAD();
    CHECK(ImpersonateSelf(SecurityImpersonation)); CHECK(ZONE(url[0]) == 2 && ZONE(url[0]) == 2);
    become(IDENTIFICATION); CHECK(ZONE(url[0]) == ~0u && ZONE(url[0]) == ~0u);
    RevertToSelf(); CHECK(ImpersonateSelf(SecurityAnonymous)); CHECK(ZONE(url[0]) == ~0u); RevertToSelf();   /* (1347; no row, inferred from identification_level: question 273) */
    /* ... and a key that cannot be opened for another reason is not one that may be read: Zones leads in a circle (error 87;
     * no row, inferred: a security check fails closed; question 294) */
    HKEY ie = make(CU, IE); WCHAR *sid = user_sid(); LONG (WINAPI *rename)(HKEY, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"advapi32"), "RegRenameKey");
    CHECK(ImpersonateSelf(SecurityImpersonation)); CHECK(!rename(ie, L"Zones", L"Zones1440")); swprintf(b, 300, L"\\Registry\\User\\%ls\\" IE L"\\Zones", sid); put_link(CU, IE L"\\Zones", b); LocalFree(sid);
    HKEY loop; LONG why = RegOpenKeyExW(ie, L"Zones", 0, KEY_READ, &loop); CHECK(why && why != ERROR_FILE_NOT_FOUND && why != ERROR_ACCESS_DENIED);
    CHECK(ZONE(url[0]) == ~0u && ZONE(url[1]) == 3);
    CHECK(drop_link(CU, IE L"\\Zones")); CHECK(!rename(ie, L"Zones1440", L"Zones")); RegCloseKey(ie); CHECK(ZONE(url[0]) == 2);
    CHECK(ImpersonateSelf(SecurityImpersonation)); CHECK(ZONE(url[0]) == 2);
    deny(&d, IE L"\\ZoneMap"); CHECK(ZONE(url[0]) == 3 && ZONE(url[2]) == 3); allow(&d); CHECK(ZONE(url[0]) == 2 && ZONE(url[2]) == 1);
    /* ... and the same token made Low (q1440.zone.MapUrlToZone.low_integrity), which is another ModifiedId */
    HANDLE t; CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &t));
    TOKEN_STATISTICS was = ids_of(t); set_low(t); TOKEN_STATISTICS is = ids_of(t); CloseHandle(t);
    CHECK(ZONE(url[0]) == 3 && ZONE(url[2]) == 3); CHECK(is.TokenId.LowPart == was.TokenId.LowPart && is.ModifiedId.LowPart != was.ModifiedId.LowPart);
    RevertToSelf();
    /* ... and a Low token of another process that has the ids of ours */
    const DWORD id = use_ids(0x110000) + 10; WCHAR self[MAX_PATH], line[MAX_PATH + 80];
    HANDLE own = token_with_ids(id, id + 100, FALSE), theirs; was = ids_of(own); CHECK(was.TokenId.LowPart == id && was.ModifiedId.LowPart == id + 100);
    GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(line, MAX_PATH + 80, L"\"%ls\" lendtoken %lu %lu %lu", self, GetCurrentProcessId(), id, id + 100);
    CHECK((theirs = (HANDLE)(ULONG_PTR)end(start(line))) != NULL); is = ids_of(theirs); CHECK(is.TokenId.LowPart == id && is.ModifiedId.LowPart == id + 100);
    CHECK(SetThreadToken(NULL, own)); CHECK(ZONE(url[0]) == 2 && ZONE(url[2]) == 1);
    CHECK(SetThreadToken(NULL, theirs)); CHECK(ZONE(url[0]) == 3 && ZONE(url[2]) == 3);
    CHECK(SetThreadToken(NULL, own)); CHECK(ZONE(url[0]) == 2 && ZONE(url[2]) == 1);
    RevertToSelf(); CloseHandle(own); CloseHandle(theirs); IInternetSecurityManager_Release(sm);
}

/* TreeSetNamedSecurityInfo: which subkeys it came to; "gonf" is deleted before its turn */
static DWORD root_status;
static VOID WINAPI visited(LPWSTR name, DWORD status, PPROG_INVOKE_SETTING s, PVOID gone, BOOL set)
{
    (void)s;
    WCHAR *p = wcsrchr(name, '\\');
    root_status = status;   /* (the root is the last) */
    if (p[1] == 'k' && (set || status)) see(_wtoi(p + 2));
    if (gone && !wcscmp(p, L"\\gone")) CHECK(!RegDeleteKeyW(CU, BASE L"\\few\\gonf"));
}
/* the calls as Windows sweep156 wrote them down: name=status/set/setting */
static char calls[1000];
static VOID WINAPI write_down(LPWSTR name, DWORD status, PPROG_INVOKE_SETTING s, PVOID arg, BOOL set)
{
    (void)arg;
    sprintf(calls + strlen(calls), " %ls=%lu/%d/%d", wcsstr(name, L"q1440t"), status, set, *s);
}
#define Q L"Software\\q1440t"
static void tree_rows(void)
{
#define K0 " q1440t\\k0\\in=0/1/2 q1440t\\k0=0/1/2 q1440t\\k1=0/0/2"
#define K1 " q1440t\\k1\\in=0/1/2 q1440t\\k1=0/1/2"
#define K2 " q1440t\\k2=0/0/2 q1440t\\k2\\in=0/1/2 q1440t\\k2=0/1/2 q1440t=0/1/2"
    static const struct { const char *row; const WCHAR *denied; DWORD ret; const char *set[2], *reset[2]; } rows[] = {   /* [0] ProgressInvokeOnError, [1] ...EveryObject */
        { "normal", NULL, 0, { "", K0 K1 K2 }, { "", K0 K1 K2 } },
        { "one_subkey_denied", Q L"\\k1", 0, { " q1440t\\k1=5/1/3", K0 " q1440t\\k1=5/1/2" K2 }, { "", K0 K1 K2 } },
        { "root_denied", Q, 0, { "", K0 K1 K2 }, { "", K0 K1 K2 } },
        { "missing", NULL, 2, { " q1440t_none=2/0/3", " q1440t_none=2/0/2" }, { " q1440t_none=2/0/3", " q1440t_none=2/0/2" } } };
    PSECURITY_DESCRIPTOR sd; PACL acl; BOOL has, def; HKEY k;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;CI;KA;;;WD)(A;CI;KR;;;AN)", SDDL_REVISION_1, &sd, NULL);
    GetSecurityDescriptorDacl(sd, &has, &acl, &def);
    for (int i = 0; i < 16; i++) {
        int row = i / 4, reset = i / 2 % 2, every = i % 2, entry = 0;
        const char *want = (reset ? rows[row].reset : rows[row].set)[every];
        WCHAR *name = row == 3 ? L"CURRENT_USER\\" Q L"_none" : L"CURRENT_USER\\" Q;
        struct denied d; DWORD r;
        for (int j = 0; j < 3; j++) { WCHAR b[60]; swprintf(b, 60, Q L"\\k%d\\in", j); RegCloseKey(make(CU, b)); }
        if (rows[row].denied) deny(&d, rows[row].denied);
        calls[0] = 0;
        if (reset) r = TreeResetNamedSecurityInfoW(name, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL, FALSE, (FN_PROGRESS)(void *)write_down, every ? ProgressInvokeEveryObject : ProgressInvokeOnError, NULL);
        else r = TreeSetNamedSecurityInfoW(name, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL, TREE_SEC_INFO_SET, (FN_PROGRESS)(void *)write_down, every ? ProgressInvokeEveryObject : ProgressInvokeOnError, NULL);
        for (int j = 0; j < 3; j++) {   /* did the entry for anonymous arrive? */
            WCHAR b[60]; static BYTE have[3000]; DWORD n = sizeof have; char *t = NULL;
            swprintf(b, 60, Q L"\\k%d", j); CHECK(!RegOpenKeyExW(CU, b, 0, READ_CONTROL, &k)); RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, have, &n); RegCloseKey(k);
            if (ConvertSecurityDescriptorToStringSecurityDescriptorA(have, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &t, NULL)) entry += strstr(t, ";;;AN)") != NULL;
            LocalFree(t);
        }
        if (r != rows[row].ret || strcmp(calls, want) || entry != (row == 3 ? 0 : 3)) { printf("FAIL tree.Tree%sNamedSecurityInfoW.%s.%s: %lu, new entry in %d,%s\n", reset ? "Reset" : "Set", every ? "ProgressInvokeEveryObject" : "ProgressInvokeOnError", rows[row].row, r, entry, calls); fails++; }
        if (rows[row].denied) allow(&d);
        RegDeleteTreeW(CU, Q);
    }
    LocalFree(sd);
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
    RUNS("TreeSetNamedSecurityInfo") bad = tree_set(BASE L"\\tree", ALLOWED, NULL) || missing(200) || twice(200); END
    /* all of them, however many (it stopped after 4096 and said success) */
    make_keys(CU, BASE L"\\many", L"k%04d", 4200);
    CHECK(tree_set(BASE L"\\many", ALLOWED, NULL) == ERROR_SUCCESS); CHECK(!missing(4200));
    /* new rights without "list the subkeys": the subkeys get them too; the next time they cannot be found: the root's status */
    make_keys(CU, BASE L"\\few", L"k%d", 3);
    RegCloseKey(make(CU, BASE L"\\few\\gone")); RegCloseKey(make(CU, BASE L"\\few\\gonf"));
    CHECK(tree_set(BASE L"\\few", ALLOWED, L"") == ERROR_SUCCESS); CHECK(!missing(3));   /* a key deleted before its turn */
    CHECK(tree_set(BASE L"\\few", L"D:P(A;;0xF0037;;;WD)", NULL) == ERROR_SUCCESS); CHECK(!missing(3));
    CHECK(tree_set(BASE L"\\few", L"D:P(A;;0xF0037;;;WD)", NULL) == ERROR_SUCCESS); CHECK(missing(3) == 3 && root_status == ERROR_ACCESS_DENIED);
    tree_rows();
}

/* reg.exe with one subkey that may not be read, and with HKLM's closed keys: Win11 26100, sweep156 tool.* */
static BOOL there(const WCHAR *path) { HKEY k; LONG r = RegOpenKeyExW(CU, path, 0, READ_CONTROL, &k); if (!r) RegCloseKey(k); return !r; }
static DWORD values_of(const WCHAR *path) { HKEY k; DWORD n = 99; if (!RegOpenKeyExW(CU, path, 0, KEY_READ, &k)) { RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL); RegCloseKey(k); } return n; }
static void reg_rows(void)
{
#define HK "HKEY_CURRENT_USER\\Software\\q1440t"
#define V0 "|    v0    REG_SZ    x|"
#define FILE_ L"C:\\windows\\temp\\w1440j.reg"
#define NO "ERROR: Access is denied.|"
#define YES "The operation completed successfully.|"
    static const struct { const char *row; const WCHAR *line; DWORD code; const char *text; int file, copy, copied, left, values; } rows[] = {   /* bits: k0 1, k1 2, k2 4 */
        { "export", L"reg.exe export HKCU\\" Q L" " FILE_ L" /y", 0, YES, 5, 0, 0, 7, 2 },
        { "query_s", L"reg.exe query HKCU\\" Q L" /s", 0, "|" HK V0 "    v1    REG_SZ    x|" HK "\\k0" V0 HK "\\k0\\in" V0 HK "\\k1|" HK "\\k2" V0 HK "\\k2\\in" V0, 0, 0, 0, 7, 2 },
        { "copy_s", L"reg.exe copy HKCU\\" Q L" HKCU\\" Q L"2 /s /f", 1, NO, 0, 1, 2, 7, 2 },
        { "delete_va.with_a_denied_subkey", L"reg.exe delete HKCU\\" Q L" /va /f", 0, YES, 0, 0, 0, 7, 0 },
        { "delete_va.on_the_denied_key", L"reg.exe delete HKCU\\" Q L"\\k1 /va /f", 1, NO, 0, 0, 0, 7, 2 },
        { "delete_f.with_a_denied_subkey", L"reg.exe delete HKCU\\" Q L" /f", 1, "ERROR: Delete request is partially completed.|", 0, 0, 0, 2, 2 },
        { "query.the_denied_key", L"reg.exe query HKCU\\" Q L"\\k1", 1, NO, 0, 0, 0, 7, 2 },
        { "export.the_denied_key", L"reg.exe export HKCU\\" Q L"\\k1 " FILE_ L" /y", 1, NO, 0, 0, 0, 7, 2 },
        { "export.HKLM_SECURITY", L"reg.exe export HKLM\\SECURITY " FILE_ L" /y", 1, NO, 0, 0, 0, 7, 2 }, { "query_s.HKLM_SECURITY", L"reg.exe query HKLM\\SECURITY /s", 1, NO, 0, 0, 0, 7, 2 },
        { "export.HKLM_SAM", L"reg.exe export HKLM\\SAM " FILE_ L" /y", 0, YES, 8, 0, 0, 7, 2 }, { "query_s.HKLM_SAM", L"reg.exe query HKLM\\SAM /s", 0, "|HKEY_LOCAL_MACHINE\\SAM\\SAM|", 0, 0, 0, 7, 2 },
        { "query.HKLM_SECURITY", L"reg.exe query HKLM\\SECURITY", 1, NO, 0, 0, 0, 7, 2 } };
    static const WCHAR *const keys[] = { Q, Q L"\\k0", Q L"\\k0\\in", Q L"\\k1", Q L"\\k1\\in", Q L"\\k2", Q L"\\k2\\in" };
    for (int i = 0; i < 13; i++) {
        struct denied d; char text[1000]; int m = 0, file = 0, copy = 0, left = 0;
        for (int j = 0; j < 7; j++) put_text(CU, keys[j], L"v0", L"x");
        put_text(CU, Q, L"v1", L"x");
        deny(&d, Q L"\\k1"); DeleteFileW(FILE_);
        DWORD code = end(start(rows[i].line));
        for (const char *p = out; *p && m < 999; p++) if (*p != '\r') { char c = *p == '\n' || *p == '\t' ? '|' : *p; if (c != '|' || !m || text[m - 1] != '|') text[m++] = c; }
        text[m] = 0;
        if (load(FILE_)) file = !!strstr(out, "\\k0]") | !!strstr(out, "\\k1]") << 1 | !!strstr(out, "\\k2]") << 2 | (strstr(out, "[HKEY_LOCAL_MACHINE\\SAM]") && !strstr(out, "SAM\\SAM")) << 3;
        for (int j = 0; j < 3; j++) { WCHAR b[60]; swprintf(b, 60, Q L"2\\k%d", j); copy |= there(b) << j; swprintf(b, 60, Q L"\\k%d", j); left |= there(b) << j; }
        DWORD copied = there(Q L"2") ? values_of(Q L"2") : 0, values = values_of(Q);
        if (code != rows[i].code || strcmp(text, rows[i].text) || file != rows[i].file || copy != rows[i].copy || (int)copied != rows[i].copied || left != rows[i].left || (int)values != rows[i].values) {
            printf("FAIL tool.%s: exit code %lu [%s] file %d, copy %d with %lu values, left %d with %lu values\n", rows[i].row, code, text, file, copy, copied, left, values); fails++;
        }
        allow(&d); RegDeleteTreeW(CU, Q); RegDeleteTreeW(CU, Q L"2");
    }
}

/* what is there: <values>v{ name=...}, a link not entered */
static void tree(HKEY r, const WCHAR *p, char *o)
{
    HKEY k; DWORD n, v = 0, t = 0; WCHAR name[80];
    if (RegOpenKeyExW(r, p, REG_OPTION_OPEN_LINK, KEY_READ, &k)) { strcat(o, "GONE"); return; }
    if (!RegQueryValueExW(k, L"SymbolicLinkValue", NULL, &t, NULL, NULL) && t == REG_LINK) { strcat(o, "LINK"); RegCloseKey(k); return; }
    RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &v, NULL, NULL, NULL, NULL); sprintf(o + strlen(o), "%luv{", v);
    for (DWORD i = 0; n = 80, !RegEnumKeyExW(k, i, name, &n, NULL, NULL, NULL, NULL); i++) { sprintf(o + strlen(o), " %ls=", name); tree(k, name, o); }
    strcat(o, "}"); RegCloseKey(k);
}
static void put_link(HKEY root, const WCHAR *path, const WCHAR *to)
{
    HKEY k = NULL;
    CHECK(!RegCreateKeyExW(root, path, 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (const BYTE *)to, (DWORD)wcslen(to) * 2)); RegCloseKey(k);
}
static BOOL drop_link(HKEY root, const WCHAR *path)   /* the link itself; whether there was one */
{
    HKEY k; char is[600] = ""; tree(root, path, is); if (strcmp(is, "LINK")) return FALSE;
    CHECK(!RegOpenKeyExW(root, path, REG_OPTION_OPEN_LINK, KEY_ALL_ACCESS, &k)); CHECK(!((LONG (WINAPI *)(HKEY))GetProcAddress(GetModuleHandleW(L"ntdll"), "NtDeleteKey"))(k)); RegCloseKey(k);
    return TRUE;
}
static BOOL is_value(HKEY root, const WCHAR *path, const WCHAR *name, const WCHAR *v, DWORD chars)
{
    WCHAR b[100]; DWORD n = sizeof b;
    return !RegGetValueW(root, path, name, RRF_RT_ANY, NULL, b, &n) && n == chars * 2 && !memcmp(b, v, n);
}
static WCHAR *user_sid(void)   /* LocalFree */
{
    BYTE user[200]; DWORD n = sizeof user; WCHAR *sid = NULL; HANDLE t; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t));
    CHECK(GetTokenInformation(t, TokenUser, user, n, &n)); CloseHandle(t); CHECK(ConvertSidToStringSidW(((TOKEN_USER *)user)->User.Sid, &sid));
    return sid;
}
/* the ways to delete a key; the answer */
enum { REG, REG_VA, REG_M0, TREE, TREE_HANDLE, SHELL, KEY_, VALUE_M0, REG_TWICE, TREE_TWICE };
static DWORD delete_by(int how, HKEY root, const char *root_name, const WCHAR *path)
{
    WCHAR line[300]; HKEY k; DWORD r = 99;
    switch (how) {
    case TREE: return RegDeleteTreeW(root, path);
    case TREE_TWICE: RegDeleteTreeW(root, path); return RegDeleteTreeW(root, path);
    case SHELL: return SHDeleteKeyW(root, path);
    case KEY_: return RegDeleteKeyW(root, path);
    case TREE_HANDLE: case VALUE_M0:
        if (!RegOpenKeyExW(root, path, 0, KEY_ALL_ACCESS, &k)) { r = how == VALUE_M0 ? RegDeleteValueW(k, L"m0") : RegDeleteTreeW(k, NULL); RegCloseKey(k); }
        return r;
    }
    swprintf(line, 300, L"reg.exe delete \"%hs\\%ls\" /f%ls", root_name, path, how == REG_VA ? L" /va" : how == REG_M0 ? L" /v m0" : L"");
    if (how == REG_TWICE) end(start(line));
    return end(start(line));
}

/* Win11 26100, q1440.hkcr.*: every single delete takes the user's key or value if there is one, else the machine's */
#define CLS L"Software\\Classes\\w1440cls"
static void classes_rows(void)
{
#define PART "ERROR: Delete request is partially completed."
#define U0 "2v{ both=0v{ ub=1v{}} uonly=0v{ u=1v{}}}"
#define M0 "2v{ both=0v{ mb=1v{}} monly=0v{ m=1v{}}}"
    static const struct { const char *row; int how; const WCHAR *sub; int in; DWORD ret; const char *user, *machine; } rows[] = {   /* in: 1 the user's, 2 the machine's, 4 its uonly refuses, 8 its monly refuses */
        { "reg_delete.both", REG, L"", 3, 0, "GONE", "2v{ both=0v{}}" }, { "reg_delete.both.both", REG, L"\\both", 3, 0, "2v{ uonly=0v{ u=1v{}}}", "2v{ both=0v{} monly=0v{ m=1v{}}}" },
        { "reg_delete.monly.both", REG, L"\\monly", 3, 0, U0, "2v{ both=0v{ mb=1v{}}}" }, { "reg_delete.uonly.both", REG, L"\\uonly", 3, 0, "2v{ both=0v{ ub=1v{}}}", M0 },
        { "reg_delete_va.both", REG_VA, L"", 3, 0, "0v{ both=0v{ ub=1v{}} uonly=0v{ u=1v{}}}", "1v{ both=0v{ mb=1v{}} monly=0v{ m=1v{}}}" }, { "reg_delete_v_m0.both", REG_M0, L"", 3, 0, U0, "1v{ both=0v{ mb=1v{}} monly=0v{ m=1v{}}}" },
        { "RegDeleteTreeW_by_name.both", TREE, L"", 3, 0, "GONE", "2v{}" }, { "RegDeleteTreeW_of_the_handle.both", TREE_HANDLE, L"", 3, 0, "0v{}", "0v{}" },
        { "SHDeleteKeyW.both", SHELL, L"", 3, 0, "GONE", "2v{ both=0v{}}" }, { "RegDeleteKeyW.both.both", KEY_, L"\\both", 3, 5, U0, M0 }, { "RegDeleteKeyW.monly.both", KEY_, L"\\monly", 3, 5, U0, M0 },
        { "RegDeleteValueW.m0.both", VALUE_M0, L"", 3, 0, U0, "1v{ both=0v{ mb=1v{}} monly=0v{ m=1v{}}}" }, { "reg_delete_twice.both", REG_TWICE, L"", 3, 0, "GONE", "GONE" }, { "RegDeleteTreeW_twice.both", TREE_TWICE, L"", 3, 0, "GONE", "GONE" },
        { "reg_delete.both.HKCU_subkey_refused", REG, L"", 7, 1, "2v{ uonly=0v{ u=1v{}}}", "2v{ both=0v{}}" }, { "RegDeleteTreeW_by_name.both.HKCU_subkey_refused", TREE, L"", 7, 5, "2v{ uonly=0v{ u=1v{}}}", "2v{}" },
        { "RegDeleteTreeW_of_the_handle.both.HKCU_subkey_refused", TREE_HANDLE, L"", 7, 5, "2v{ uonly=0v{ u=1v{}}}", "2v{}" }, { "SHDeleteKeyW.both.HKCU_subkey_refused", SHELL, L"", 7, 5, "2v{ uonly=0v{ u=1v{}}}", "2v{ both=0v{}}" },
        { "reg_delete.both.HKLM_subkey_refused", REG, L"", 11, 1, "2v{}", "2v{ both=0v{} monly=0v{ m=1v{}}}" }, { "RegDeleteTreeW_by_name.both.HKLM_subkey_refused", TREE, L"", 11, 5, "2v{ uonly=0v{ u=1v{}}}", "2v{ monly=0v{ m=1v{}}}" },
        { "RegDeleteTreeW_of_the_handle.both.HKLM_subkey_refused", TREE_HANDLE, L"", 11, 5, "2v{ uonly=0v{ u=1v{}}}", "2v{ monly=0v{ m=1v{}}}" }, { "SHDeleteKeyW.both.HKLM_subkey_refused", SHELL, L"", 11, 0, "GONE", "2v{ both=0v{} monly=0v{ m=1v{}}}" },
        { "reg_delete.HKCU_only", REG, L"", 1, 0, "GONE", "GONE" }, { "RegDeleteTreeW_of_the_handle.HKCU_only", TREE_HANDLE, L"", 1, 0, "0v{}", "GONE" }, { "reg_delete.uonly.HKLM_only", REG, L"\\uonly", 2, 1, "GONE", M0 },
        { "reg_delete.HKLM_only", REG, L"", 2, 0, "GONE", "GONE" }, { "SHDeleteKeyW.HKLM_only", SHELL, L"", 2, 0, "GONE", "GONE" }, { "RegDeleteValueW.m0.HKLM_only", VALUE_M0, L"", 2, 0, "GONE", "1v{ both=0v{ mb=1v{}} monly=0v{ m=1v{}}}" } };
    for (int i = 0; i < (int)(sizeof rows / sizeof *rows); i++) {
        const int in = rows[i].in; char user[600] = "", machine[600] = ""; WCHAR path[100];
        if (in & 1) { put_text(CU, CLS, L"v0", L"x"); put_text(CU, CLS, L"u0", L"u"); put_text(CU, CLS L"\\both\\ub", L"v0", L"x"); put_text(CU, CLS L"\\uonly\\u", L"v0", L"x"); }
        if (in & 2) { put_text(LM, CLS, L"v0", L"x"); put_text(LM, CLS, L"m0", L"m"); put_text(LM, CLS L"\\both\\mb", L"v0", L"x"); put_text(LM, CLS L"\\monly\\m", L"v0", L"x"); }
        if (in & 4) CHECK(!set_access(CU, CLS L"\\uonly", DENIED));
        if (in & 8) CHECK(!set_access(LM, CLS L"\\monly", DENIED));
        swprintf(path, 100, L"w1440cls%ls", rows[i].sub);
        DWORD r = delete_by(rows[i].how, HKEY_CLASSES_ROOT, "HKCR", path);
        if (rows[i].how <= REG_M0) CHECK(!(in & 12) == !strstr(out, PART));
        if (in & 4) CHECK(!set_access(CU, CLS L"\\uonly", ALLOWED));
        if (in & 8) CHECK(!set_access(LM, CLS L"\\monly", ALLOWED));
        tree(CU, CLS, user); tree(LM, CLS, machine);
        if (r != rows[i].ret || strcmp(user, rows[i].user) || strcmp(machine, rows[i].machine)) { printf("FAIL hkcr.%s: %lu, HKCU=%s HKLM=%s\n", rows[i].row, r, user, machine); fails++; }
        RegDeleteTreeW(CU, CLS); RegDeleteTreeW(LM, CLS);
    }
}

/* Titania's own functions that remove one registration: the user's class when there is one, else the machine's, the other whole (bug:
 * RegDeleteTree empties both, as on Windows, and a second delete took the machine's) */
#define CLS_ID "{FFFF1441-0000-0000-0000-000000000000}"
#define CLS_ID_W L"{FFFF1441-0000-0000-0000-000000000000}"
#define REGFILE "C:\\windows\\temp\\w1440c.reg"
#define REGFILE_W L"C:\\windows\\temp\\w1440c.reg"
static const GUID CLS_GUID = { 0xFFFF1441, 0, 0, { 0 } };
static void write_text(const char *file, const char *text) { DWORD n; HANDLE h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(WriteFile(h, text, (DWORD)strlen(text), &n, NULL)); CloseHandle(h); }
static void by_inf(void)
{
    write_text("C:\\windows\\temp\\w1440c.inf", "[Version]\r\nSignature=\"$CHICAGO$\"\r\n[S]\r\nDelReg=D\r\n[D]\r\nHKCR,w1440cls\r\n");
    HINF inf = SetupOpenInfFileW(L"C:\\windows\\temp\\w1440c.inf", NULL, INF_STYLE_WIN4, NULL); CHECK(inf != INVALID_HANDLE_VALUE);
    CHECK(SetupInstallFromInfSectionW(NULL, inf, L"S", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL)); SetupCloseInfFile(inf);
}
static void by_delnode(void) { BOOL (WINAPI *f)(HKEY, LPCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"setupapi"), "pSetupRegistryDelnode"); CHECK(f && f(HKEY_CLASSES_ROOT, L"w1440cls")); }
static void by_regedit(void) { write_text(REGFILE, "REGEDIT4\r\n\r\n[-HKEY_CLASSES_ROOT\\w1440cls]\r\n"); CHECK(!end(start(L"C:\\windows\\regedit.exe /s " REGFILE_W))); }
static void by_reg_import(void) { write_text(REGFILE, "REGEDIT4\r\n\r\n[-HKEY_CLASSES_ROOT\\w1440cls]\r\n"); CHECK(!end(start(L"reg import " REGFILE_W))); }
static void by_scrobj(void)
{
    write_text("C:\\windows\\temp\\w1440c.wsc", "<component><registration description=\"d\" progid=\"w1440cls\" version=\"1\" classid=\"" CLS_ID "\"/></component>");
    HRESULT (WINAPI *f)(BOOL, LPCWSTR) = (void *)GetProcAddress(LoadLibraryW(L"scrobj"), "DllInstall"); CHECK(f && f(FALSE, L"C:\\windows\\temp\\w1440c.wsc") == S_OK);
}
static void by_atl(void)
{
    static const GUID ID = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }, IID = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    IUnknown *r = NULL; CHECK(CoCreateInstance(&ID, NULL, CLSCTX_INPROC_SERVER, &IID, (void **)&r) == S_OK); if (!r) return;
    /* Win11 26100, q1440.fixed.HKCR.*: StringUnregister keeps a key with a subkey that the script does not name, Delete in StringRegister takes all of it */
    HRESULT (WINAPI **run)(void *, LPCOLESTR) = *(HRESULT (WINAPI ***)(void *, LPCOLESTR))r; char was[600] = "", is[600] = "";
    tree(HKEY_CLASSES_ROOT, L"w1440cls", was); CHECK(run[10](r, L"HKCR { ForceRemove w1440cls { } }") == S_OK); tree(HKEY_CLASSES_ROOT, L"w1440cls", is); CHECK(!strcmp(was, is));
    CHECK(run[9](r, L"HKCR { Delete w1440cls }") == S_OK); IUnknown_Release(r);
}
static void by_comcat(void)
{
    ICatRegister *r = NULL; CHECK(CoCreateInstance(&CLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ICatRegister, (void **)&r) == S_OK); if (!r) return;
    CHECK(ICatRegister_UnRegisterCategories(r, 1, (CATID *)&CLS_GUID) == S_OK); ICatRegister_Release(r);
}
static void by_dmo(void) { CHECK(DMOUnregister(&CLS_GUID, &NIL) == S_OK); }
static void by_proxy(void)
{
    static const BYTE info[128]; const void *list[2] = { info, NULL };   /* a ProxyFileInfo without interfaces */
    HRESULT (WINAPI *f)(HMODULE, const void **, const GUID *) = (void *)GetProcAddress(LoadLibraryW(L"rpcrt4"), "NdrDllUnregisterProxy"); CHECK(f && f(GetModuleHandleW(NULL), list, &CLS_GUID) == S_OK);
}
static void by_npptools(void) { LONG (WINAPI *f)(HKEY, const char *) = (void *)GetProcAddress(LoadLibraryW(L"npptools"), "recursiveDeleteKey"); CHECK(f && !f(HKEY_CLASSES_ROOT, "w1440cls")); }
/* both parts of a class: root a value v0 and one of its own, subkeys in both parts and in one */
static void put_class(HKEY root, const WCHAR *path)
{
    const BOOL user = root == CU; WCHAR b[200];
    put_text(root, path, L"v0", L"x"); put_text(root, path, user ? L"u0" : L"m0", L"y");
    swprintf(b, 200, L"%ls\\both\\%ls", path, user ? L"ub" : L"mb"); put_text(root, b, L"v0", L"x");
    swprintf(b, 200, user ? L"%ls\\uonly\\u" : L"%ls\\monly\\m", path); put_text(root, b, L"v0", L"x");
}
static void callers(void)
{
    static const struct { const char *name; void (*run)(void); const WCHAR *key; } by[] = { { "INF DelReg", by_inf, L"w1440cls" }, { "pSetupRegistryDelnode", by_delnode, L"w1440cls" }, { "regedit /s", by_regedit, L"w1440cls" },
        { "reg import", by_reg_import, L"w1440cls" }, { "scrobj, program id", by_scrobj, L"w1440cls" }, { "scrobj, class", by_scrobj, L"CLSID\\" CLS_ID_W }, { "IRegistrar", by_atl, L"w1440cls" },
        { "ICatRegister", by_comcat, L"Component Categories\\" CLS_ID_W }, { "DMOUnregister", by_dmo, L"DirectShow\\MediaObjects\\FFFF1441-0000-0000-0000-000000000000" }, { "NdrDllUnregisterProxy", by_proxy, L"CLSID\\" CLS_ID_W }, { "npptools", by_npptools, L"w1440cls" } };
    RegCloseKey(make(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\Categories"));
    /* a script without a name does not empty the root it stands in */
    {
        static const GUID ID = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }, IID = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
        IUnknown *r = NULL; put_text(CU, BASE L"\\noname", L"v", L"whole"); CHECK(CoCreateInstance(&ID, NULL, CLSCTX_INPROC_SERVER, &IID, (void **)&r) == S_OK);
        for (int i = 9; r && i < 11; i++) (*(HRESULT (WINAPI ***)(void *, LPCOLESTR))r)[i](r, L"HKCU { ForceRemove '' }");   /* StringRegister, StringUnregister */
        if (r) IUnknown_Release(r);
        CHECK(is_value(CU, BASE L"\\noname", L"v", L"whole", 6)); RegDeleteTreeW(CU, BASE L"\\noname");
    }
    for (int i = 0; i < 2 * (int)(sizeof by / sizeof *by); i++) {
        const int in = i % 2 ? 2 : 3; WCHAR path[200]; char user[600] = "", machine[600] = "";
        swprintf(path, 200, L"Software\\Classes\\%ls", by[i / 2].key);
        if (in & 1) put_class(CU, path);
        put_class(LM, path);
        by[i / 2].run(); tree(CU, path, user); tree(LM, path, machine);
        if (strcmp(user, "GONE") || strcmp(machine, in == 3 ? M0 : "GONE")) { printf("FAIL %s, %s: HKCU=%s HKLM=%s\n", by[i / 2].name, in == 3 ? "both" : "HKLM only", user, machine); fails++; }
        RegDeleteTreeW(CU, path); RegDeleteTreeW(LM, path);
    }
    /* a type library: the version key goes with the user's last language */
#define TLB L"Software\\Classes\\TypeLib\\" CLS_ID_W
    ICreateTypeLib2 *ct = NULL; ITypeLib *tl = NULL; char user[600] = "", machine[600] = "";
    const SYSKIND sys = sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32;
    CHECK(CreateTypeLib2(sys, L"C:\\windows\\temp\\w1440c.tlb", &ct) == S_OK); ICreateTypeLib2_SetGuid(ct, &CLS_GUID); ICreateTypeLib2_SetVersion(ct, 1, 0); ICreateTypeLib2_SetLcid(ct, 0);
    CHECK(ICreateTypeLib2_SaveAllChanges(ct) == S_OK); ICreateTypeLib2_Release(ct);
    CHECK(LoadTypeLibEx(L"C:\\windows\\temp\\w1440c.tlb", REGKIND_NONE, &tl) == S_OK); HRESULT (WINAPI *for_user)(ITypeLib *, OLECHAR *, OLECHAR *) = (void *)GetProcAddress(GetModuleHandleW(L"oleaut32"), "RegisterTypeLibForUser"); CHECK(for_user && for_user(tl, L"C:\\windows\\temp\\w1440c.tlb", NULL) == S_OK); ITypeLib_Release(tl);
    put_text(LM, TLB L"\\1.0", L"v0", L"x"); put_text(LM, TLB L"\\1.0\\FLAGS", L"v0", L"x"); put_text(LM, TLB L"\\1.0\\HELPDIR", L"v0", L"x");
    CHECK(UnRegisterTypeLib(&CLS_GUID, 1, 0, 0, sys) == S_OK);
    tree(CU, TLB L"\\1.0", user); tree(LM, TLB, machine);
    if (strcmp(user, "GONE") || strcmp(machine, "0v{ 1.0=1v{ FLAGS=1v{} HELPDIR=1v{}}}")) { printf("FAIL UnRegisterTypeLib: HKCU=%s HKLM=%s\n", user, machine); fails++; }
    RegDeleteTreeW(CU, TLB); RegDeleteTreeW(LM, TLB);
}
/* a link in one part of a class: what the asked name does not lead to stays (which keys Windows takes is not recorded) */
static void link_in_a_part(void)
{
#define OTHER L"Software\\Classes\\w1440other"
    static const int by[] = { TREE, TREE_HANDLE, REG, SHELL };
    HKEY k; WCHAR *sid = user_sid(), to[300]; char is[600];
    for (int i = 0; i < 4; i++) {
        /* the machine's is a link: it stays one, with its target */
        put_class(CU, CLS); put_class(LM, OTHER); put_link(LM, CLS, L"\\Registry\\Machine\\" OTHER);
        CHECK(!delete_by(by[i], HKEY_CLASSES_ROOT, "HKCR", L"w1440cls"));
        CHECK(!RegOpenKeyExW(LM, CLS, 0, KEY_READ, &k)); RegCloseKey(k); is[0] = 0; tree(LM, OTHER, is); if (strcmp(is, M0)) { printf("FAIL the machine's part is a link, %d: %s\n", by[i], is); fails++; }
        RegDeleteTreeW(CU, CLS); CHECK(drop_link(LM, CLS)); RegDeleteTreeW(LM, OTHER);
        /* the user's is a link to another class, which the machine has too */
        if (by[i] == TREE_HANDLE) continue;   /* (such a handle is one to the other class) */
        for (int own = 0; own < 2; own++) {
            put_class(CU, OTHER); put_class(LM, OTHER); if (own) put_class(LM, CLS);
            swprintf(to, 300, L"\\Registry\\User\\%ls\\" OTHER, sid); put_link(CU, CLS, to);
            delete_by(by[i], HKEY_CLASSES_ROOT, "HKCR", L"w1440cls");
            is[0] = 0; tree(LM, OTHER, is); if (strcmp(is, M0)) { printf("FAIL the user's part is a link, %d: the target's machine part %s\n", by[i], is); fails++; }
            if (own) { is[0] = 0; tree(LM, CLS, is); if (strcmp(is, M0)) { printf("FAIL the user's part is a link, %d: the machine's part %s\n", by[i], is); fails++; } }
            CHECK(drop_link(CU, CLS));
            RegDeleteTreeW(CU, OTHER); RegDeleteTreeW(LM, OTHER); RegDeleteTreeW(LM, CLS);
        }
    }
    LocalFree(sid);
}

/* A prefix that cannot be written: a delete that is not saved fails and changes nothing, in this process and in the files: a class of the
 * user and the machine, one of the machine, one with a subkey that refuses */
static void part_of(const WCHAR *cls, char *is) { WCHAR b[100]; is[0] = 0; swprintf(b, 100, L"Software\\Classes\\%ls", cls); tree(CU, b, is); strcat(is, " | "); tree(LM, b, is); }
static int unsaved(const char *what)
{
    static const WCHAR *const cls[] = { L"w1440both", L"w1440mach", L"w1440deny" };
    static const char *const want[] = { U0 " | " M0, "GONE | " M0, "2v{ both=0v{ ub=1v{}} uonly=0v{ u=1v{}}} | 2v{ both=0v{ mb=1v{}} monly=GONE}" };
    static const int by[] = { TREE, TREE_HANDLE, SHELL, REG, VALUE_M0 };
    for (int i = 0; i < 3; i++) {
        WCHAR b[100]; char is[1200]; swprintf(b, 100, L"Software\\Classes\\%ls", cls[i]);
        if (!strcmp(what, "unsaved-make")) { if (i != 1) put_class(CU, b); put_class(LM, b); if (i == 2) { wcscat(b, L"\\monly"); CHECK(!set_access(LM, b, DENIED)); } }
        else if (!strcmp(what, "unsaved")) for (int j = 0; j < 5; j++) {
            DWORD r = delete_by(by[j], HKEY_CLASSES_ROOT, "HKCR", cls[i]); part_of(cls[i], is);
            if (!r || strcmp(is, want[i])) { printf("FAIL not saved, %ls, way %d: %lu, %s\n", cls[i], by[j], r, is); fails++; }
        }
        part_of(cls[i], is); if (strcmp(is, want[i])) { printf("FAIL %s %ls: %s\n", what, cls[i], is); fails++; }
    }
    if (!fails) puts("UNSAVED OK");
    return fails != 0;
}
/* a system.reg that cannot be read is not an empty one: reg.exe says so and makes no file, a class' categories are not told */
static int unread(void)
{
    DeleteFileW(REGFILE_W);
    CHECK(end(start(L"reg export HKLM\\Software " REGFILE_W L" /y")) == 1); CHECK(GetFileAttributesW(REGFILE_W) == INVALID_FILE_ATTRIBUTES);
    CHECK(end(start(L"reg export HKLM\\Software\\none " REGFILE_W L" /y")) == 1); CHECK(end(start(L"reg query HKLM\\Software /s")) == 1);
    CHECK(TreeSetNamedSecurityInfoW((WCHAR *)L"MACHINE\\Software", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, TREE_SEC_INFO_SET, NULL, ProgressInvokeNever, NULL) != ERROR_SUCCESS);
    if (!fails) puts("UNREAD OK");
    return fails != 0;
}

/* A link in the tree goes and what it leads to stays, on purpose not as on Windows, which destroys it or never ends (q1440.regdel.*.link_*);
 * without a link as recorded (*.refused_subkey, *.no_link) */
#define DEL L"SYSTEM\\W1440del"
static void link_rows(void)
{
#define OUT_ " out=0v{ s1=0v{ deep=1v{}} s2=1v{}}"
    static const struct { const char *name; int how; } by[] = { { "reg_delete", REG }, { "RegDeleteTreeW_by_name", TREE }, { "RegDeleteTreeW_of_the_handle", TREE_HANDLE }, { "SHDeleteKeyW", SHELL }, { "RegDeleteKeyW", KEY_ } };
    static const struct { const char *row; const WCHAR *link, *to; int refused; } in[] = { { "no_link", NULL, NULL, 0 }, { "link_to_a_key_outside", L"\\t\\m", L"\\out", 0 }, { "link_to_the_tree_itself", L"\\t\\m", L"\\t", 0 }, { "link_to_the_parent", L"\\t\\m", L"", 0 },
        { "link_to_nothing", L"\\t\\m", L"\\none", 0 }, { "link_two_levels_down", L"\\t\\a\\m", L"\\out", 0 }, { "refused_subkey", NULL, NULL, 1 }, { "link_and_a_refused_subkey", L"\\t\\m", L"\\out", 1 } };
    for (int i = 0; i < 40; i++) {
        const int how = by[i % 5].how, c = i / 5, refused = in[c].refused; char is[600] = "", want[600]; WCHAR a[100], b[200];
        put_text(LM, DEL L"\\out\\s1\\deep", L"v", L"x"); put_text(LM, DEL L"\\out\\s2", L"v", L"x");
        put_text(LM, DEL L"\\t", L"v", L"x"); put_text(LM, DEL L"\\t\\a\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x");
        if (in[c].link) { swprintf(a, 100, DEL L"%ls", in[c].link); swprintf(b, 200, L"\\Registry\\Machine\\" DEL L"%ls", in[c].to); put_link(LM, a, b); }
        if (refused) { put_text(LM, DEL L"\\t\\n\\in", L"v", L"x"); CHECK(!set_access(LM, DEL L"\\t\\n", DENIED)); }
        DWORD r = delete_by(how, LM, "HKLM", DEL L"\\t"), ret = how == KEY_ || (refused && how != REG) ? 5 : refused;
        if (refused) CHECK(!set_access(LM, DEL L"\\t\\n", ALLOWED));
        tree(LM, DEL, is);
        if (how == KEY_) sprintf(want, "0v{" OUT_ " t=1v{ a=0v{%s x=1v{}}%s%s z=1v{}}}", c == 5 ? " m=LINK" : "", in[c].link && c != 5 ? " m=LINK" : "", refused ? " n=0v{ in=1v{}}" : "");
        else sprintf(want, "0v{" OUT_ "%s}", !refused ? how == TREE_HANDLE ? " t=0v{}" : "" : how == TREE || how == TREE_HANDLE ? " t=1v{ n=0v{ in=1v{}} z=1v{}}" : " t=1v{ n=0v{ in=1v{}}}");
        if (r != ret || strcmp(is, want)) { printf("FAIL regdel.%s.%s: %lu, %s\n", by[i % 5].name, in[c].row, r, is); fails++; }
        RegDeleteTreeW(LM, DEL);
    }
    /* the refused key two levels down: the keys above it stay */
    for (int i = 0; i < 4; i++) {
        char is[600] = "";
        put_text(LM, DEL L"\\t\\n\\in", L"v", L"x"); put_text(LM, DEL L"\\t\\n\\jn\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x"); CHECK(!set_access(LM, DEL L"\\t\\n\\in", DENIED));
        CHECK(delete_by(by[i].how, LM, "HKLM", DEL L"\\t") == (i ? 5 : 1)); CHECK(!set_access(LM, DEL L"\\t\\n\\in", ALLOWED));
        tree(LM, DEL, is); CHECK(!strcmp(is, i == 1 || i == 2 ? "0v{ t=0v{ n=0v{ in=1v{} jn=0v{ x=1v{}}} z=1v{}}}" : "0v{ t=0v{ n=0v{ in=1v{}}}}"));
        RegDeleteTreeW(LM, DEL);
    }
    /* the named key itself may be a link: it stays, and what it leads to goes (*_of_the_link, as on Windows) */
    for (int i = 0; i < 2; i++) {
        char is[600] = "";
        put_text(LM, DEL L"\\out\\s1\\deep", L"v", L"x"); RegCloseKey(make(LM, DEL L"\\t")); put_link(LM, DEL L"\\t\\m", L"\\Registry\\Machine\\" DEL L"\\out");
        CHECK(!delete_by(i ? TREE : REG, LM, "HKLM", DEL L"\\t\\m")); tree(LM, DEL, is); CHECK(!strcmp(is, "0v{ t=0v{ m=LINK}}"));
        RegDeleteTreeW(LM, DEL);
    }
    /* ... also when it leads to a key it is in: what comes before the link goes, the rest stays (*_of_the_link.link_to_the_parent, .link_to_the_tree_itself;
     * reg.exe there ends with a stack overflow, SHDeleteKeyW is not recorded) */
    for (int i = 0; i < 8; i++) {
        const int how = by[i % 4].how; char is[600] = "";
        put_text(LM, DEL L"\\out\\s1\\deep", L"v", L"x"); put_text(LM, DEL L"\\t", L"v", L"x"); put_text(LM, DEL L"\\t\\a\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x"); put_link(LM, DEL L"\\t\\m", i < 4 ? L"\\Registry\\Machine\\" DEL : L"\\Registry\\Machine\\" DEL L"\\t");
        const DWORD r = delete_by(how == TREE_HANDLE ? TREE : how, LM, "HKLM", DEL L"\\t\\m"); tree(LM, DEL, is);
        if (r != (how == REG ? 1 : how == SHELL ? 5 : ERROR_NOT_ENOUGH_MEMORY) || strcmp(is, i < 4 ? "0v{ t=1v{ m=LINK z=1v{}}}" : "0v{ out=0v{ s1=0v{ deep=1v{}}} t=1v{ m=LINK z=1v{}}}")) { printf("FAIL regdel.%s_of_the_link.%s: %lu, %s\n", by[i % 4].name, i < 4 ? "link_to_the_parent" : "link_to_the_tree_itself", r, is); fails++; }
        RegDeleteTreeW(LM, DEL);
    }
    /* reg copy /s: a link's keys are copied, one that leads to nothing ends the copy (reg_copy.link_*) */
    for (int i = 0; i < 2; i++) {
        char is[600] = "";
        put_text(LM, DEL L"\\out\\s1", L"v", L"x"); put_text(LM, DEL L"\\t\\a", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x"); put_link(LM, DEL L"\\t\\m", i ? L"\\Registry\\Machine\\" DEL L"\\none" : L"\\Registry\\Machine\\" DEL L"\\out");
        CHECK(end(start(L"reg copy HKLM\\" DEL L"\\t HKLM\\" DEL L"\\c /s /f")) == (DWORD)i); CHECK(!i == !strstr(out, "ERROR: The system was unable to find the specified registry key or value."));
        tree(LM, DEL L"\\c", is); CHECK(!strcmp(is, i ? "0v{ a=1v{}}" : "0v{ a=1v{} m=0v{ s1=1v{}} z=1v{}}"));
        RegDeleteTreeW(LM, DEL);
    }
    /* a key that refuses behind the link ends only what is behind it; reg query /s names a link that leads to nothing (reg_copy.refused_key_outside_behind_the_link,
     * reg_query_s.link_to_nothing) */
    {
        char is[600] = ""; int n = 0;
        put_text(LM, DEL L"\\out", L"v", L"x"); put_text(LM, DEL L"\\out\\s1\\deep", L"v", L"x"); put_text(LM, DEL L"\\out\\s2", L"v", L"x"); put_text(LM, DEL L"\\t", L"v", L"x"); put_text(LM, DEL L"\\t\\a\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x");
        put_link(LM, DEL L"\\t\\m", L"\\Registry\\Machine\\" DEL L"\\out"); CHECK(!set_access(LM, DEL L"\\out\\s1", DENIED));
        CHECK(end(start(L"reg copy HKLM\\" DEL L"\\t HKLM\\" DEL L"\\c /s /f")) == 0); CHECK(!set_access(LM, DEL L"\\out\\s1", ALLOWED));
        tree(LM, DEL L"\\c", is); if (strcmp(is, "1v{ a=0v{ x=1v{}} m=1v{} z=1v{}}")) { printf("FAIL reg_copy.refused_key_outside_behind_the_link: %s\n", is); fails++; }
        CHECK(drop_link(LM, DEL L"\\t\\m")); put_link(LM, DEL L"\\t\\m", L"\\Registry\\Machine\\" DEL L"\\none");
        CHECK(end(start(L"reg query HKLM\\" DEL L"\\t /s")) == 0); for (const char *p = out; (p = strstr(p, "HKEY_LOCAL_MACHINE")); p++) n++;
        if (n != 5 || !strstr(out, "\\W1440del\\t\\m")) { printf("FAIL reg_query_s.link_to_nothing: %d keys\n", n); fails++; }
        RegDeleteTreeW(LM, DEL);
    }
    /* RegCopyTreeW ends at a link and at a key that refuses (RegCopyTreeW.link_to_a_key_outside, .link_to_nothing, .link_two_levels_down, .refused_subkey) */
    for (int i = 0; i < 4; i++) {
        static const char *const want[] = { "1v{ a=0v{ x=1v{}}}", "1v{ a=0v{ x=1v{}}}", "1v{ a=0v{}}", "1v{ a=0v{ x=1v{}}}" };
        HKEY from = NULL, to = make(LM, DEL L"\\c"); char is[600] = "";
        put_text(LM, DEL L"\\out\\s1", L"v", L"x"); put_text(LM, DEL L"\\t", L"v", L"x"); put_text(LM, DEL L"\\t\\a\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x");
        if (i < 3) put_link(LM, i == 2 ? DEL L"\\t\\a\\m" : DEL L"\\t\\m", i == 1 ? L"\\Registry\\Machine\\" DEL L"\\none" : L"\\Registry\\Machine\\" DEL L"\\out");
        else { put_text(LM, DEL L"\\t\\n\\in", L"v", L"x"); CHECK(!set_access(LM, DEL L"\\t\\n", DENIED)); }
        CHECK(!RegOpenKeyExW(LM, DEL L"\\t", 0, KEY_READ, &from)); CHECK(RegCopyTreeW(from, NULL, to) == (i < 3 ? ERROR_INVALID_PARAMETER : ERROR_ACCESS_DENIED));
        RegCloseKey(from); RegCloseKey(to); if (i == 3) CHECK(!set_access(LM, DEL L"\\t\\n", ALLOWED));
        tree(LM, DEL L"\\c", is); if (strcmp(is, want[i])) { printf("FAIL RegCopyTreeW %d: %s\n", i, is); fails++; }
        RegDeleteTreeW(LM, DEL);
    }
    HKEY k;   /* the closing backslash changes nothing */
    CHECK(!RegOpenKeyExW(LM, L"SAM\\", 0, KEY_READ, &k)); RegCloseKey(k); CHECK(RegOpenKeyExW(LM, L"SAM\\SAM\\", 0, KEY_READ, &k) == ERROR_ACCESS_DENIED);
}

/* ------------------------------------------------------------------ walks that open each subkey by its name */

/* below k, a counted name: made with the value v, or opened */
static HANDLE nt_key(HANDLE k, const WCHAR *name, int chars, int make_it, DWORD v)
{
    LONG (WINAPI *create)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtCreateKey");
    LONG (WINAPI *open)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtOpenKey");
    UNICODE_STRING s = { (USHORT)(chars * 2), (USHORT)(chars * 2), (WCHAR *)name }; OBJECT_ATTRIBUTES oa; HANDLE h = NULL; InitializeObjectAttributes(&oa, &s, OBJ_CASE_INSENSITIVE, k, NULL);
    if ((make_it ? create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, NULL) : open(&h, KEY_ALL_ACCESS, &oa)) < 0) return NULL;
    if (make_it) CHECK(!RegSetValueExW((HKEY)h, L"v", 0, REG_DWORD, (BYTE *)&v, 4));
    return h;
}
/* the subkeys of k by their counted names (NUL is @, \1 is ?) with the value v: a7(b7) */
static void counted_tree(HANDLE k, char *o)
{
    WCHAR name[80]; DWORD n;
    for (DWORD i = 0; n = 80, !RegEnumKeyExW((HKEY)k, i, name, &n, NULL, NULL, NULL, NULL); i++) {
        DWORD v = 0, size = 4, len; HANDLE c = nt_key(k, name, (int)n, 0, 0);
        if (i) strcat(o, ",");
        for (DWORD j = 0; j < n; j++) strncat(o, name[j] ? name[j] == 1 ? "?" : (char *)&name[j] : "@", 1);
        if (!c) { strcat(o, "GONE"); continue; }
        RegQueryValueExW((HKEY)c, L"v", NULL, NULL, (BYTE *)&v, &size); sprintf(o + strlen(o), "%lu(", v); len = (DWORD)strlen(o); counted_tree(c, o);
        if (strlen(o) == len) o[len - 1] = 0; else strcat(o, ")");
        CloseHandle(c);
    }
}
/* out in one line: | for an end of line */
static void one_line(char *t, int cap) { int m = 0; for (const char *p = out; *p && m < cap - 1; p++) if (*p != '\r') t[m++] = *p == '\n' ? '|' : *p; t[m] = 0; }
#define WALK L"Software\\W1440\\walk"
#define PK "HKEY_CURRENT_USER\\Software\\W1440\\walk\\P"
/* Win11 26100, q1440.nul.*: these functions and programs open "a<NUL>b" as "a". "<NUL>x" would be the key itself: there Windows' programs end with
 * a stack overflow; here the walk goes on with the hidden key, and a .reg file, which cannot name it, leaves it out */
static void counted_rows(int from, int to)
{
#define V7 "|    v    REG_DWORD    0x7||"
#define QP "|" PK V7
#define XP "[" PK "]|\"v\"=dword:00000007||"
#define X(k) "[" PK "\\" k "]|\"v\"=dword:00000007||"
#define DONE "The operation completed successfully.|"
#define NOT_THERE "ERROR: The system was unable to find the specified registry key or value.|"
    static const struct { const WCHAR *name; int chars, in; DWORD v; } keys[] = { { L"a", 1, 1 | 8 | 16, 7 }, { L"z", 1, 1 | 64, 7 }, { L"z\\c", 3, 1, 7 }, { L"\0x", 2, 32 | 64, 8 }, { L"\0x\\c", 4, 32, 9 }, { L"\1", 1, 64, 7 }, { L"0", 1, 64, 7 },
        { L"a\0b", 3, 2 | 4 | 8, 7 }, { L"a\0b\\c", 5, 4, 7 }, { L"a\0", 2, 16, 7 } };   /* in: bits of rows */
    static const struct { const char *row, *src; DWORD sh; const char *sh_copy, *query; DWORD reg; const char *reg_copy, *text; } rows[] = {
        { "ordinary_names", "a7,z7(c7)", 0, "a7,z7(c7)", QP PK "\\a" V7 PK "\\z" V7 PK "\\z\\c" V7, 0, "a7,z7(c7)", XP X("a") X("z") X("z\\c") },
        { "NUL_in_the_middle", "a@b7", 2, "a0", QP PK "\\a|", 1, "", XP },
        { "NUL_in_the_middle.with_a_subkey", "a@b7(c7)", 2, "a0", QP PK "\\a|", 1, "", XP },
        { "NUL_in_the_middle.beside_the_short_name", "a7,a@b7", 0, "a7", QP PK "\\a" V7 PK "\\a" V7, 0, "a7", XP X("a") X("a") },
        { "NUL_last.beside_the_short_name", "a7,a@7", 0, "a7", QP PK "\\a" V7 PK "\\a" V7, 0, "a7", XP X("a") X("a") },
        { "NUL_first", "@x8(c9)", 0, "@x8(c9)", QP PK "\\|    v    REG_DWORD    0x8||" PK "\\\\c|    v    REG_DWORD    0x9||", 0, "@x8(c9)", XP },
        { "NUL_first.between_others", "@x8,?7,07,z7", 0, "@x8,?7,07,z7", QP PK "\\|    v    REG_DWORD    0x8||" PK "\\\1" V7 PK "\\0" V7 PK "\\z" V7, 0, "@x8,?7,07,z7", XP X("\1") X("0") X("z") } };
    for (int i = from; i < to; i++) {
        char src[200] = "", sh[200] = "", copy[200] = "", query[1000], reg[1000], text[2][1000]; DWORD qc, rc, xc; HKEY p, d; HANDLE c;
        RegDeleteTreeW(CU, WALK); put_dword(CU, WALK L"\\P", L"v", 7); p = make(CU, WALK L"\\P");
        for (int j = 0; j < 10; j++) if (keys[j].in >> i & 1) { CHECK(c = nt_key(p, keys[j].name, keys[j].chars, 1, keys[j].v)); CloseHandle(c); }
        d = make(CU, WALK L"\\S"); const DWORD r = SHCopyKeyW(CU, WALK L"\\P", d, 0); counted_tree(d, sh); RegCloseKey(d);
        qc = end(start(L"reg query HKCU\\" WALK L"\\P /s")); one_line(query, 1000);
        rc = end(start(L"reg copy HKCU\\" WALK L"\\P HKCU\\" WALK L"\\C /s /f")); one_line(reg, 1000); d = make(CU, WALK L"\\C"); counted_tree(d, copy); RegCloseKey(d);
        for (int j = 0; j < 2; j++) {
            DeleteFileW(L"C:\\windows\\temp\\w1440n.reg"); xc = end(start(j ? L"C:\\windows\\regedit.exe /s /e C:\\windows\\temp\\w1440n.reg " L"HKEY_CURRENT_USER\\" WALK L"\\P" : L"reg export HKCU\\" WALK L"\\P C:\\windows\\temp\\w1440n.reg /y"));
            text[j][0] = 0; if (!xc && load(L"C:\\windows\\temp\\w1440n.reg")) one_line(text[j], 1000);
            const char *body = strchr(text[j], '['); if (!body || strcmp(body, rows[i].text)) { printf("FAIL nul.%s.%s: %lu, %s\n", j ? "regedit_e" : "reg_export", rows[i].row, xc, text[j]); fails++; }
        }
        counted_tree(p, src); RegCloseKey(p); CHECK(!strcmp(src, rows[i].src));
        if (r != rows[i].sh || strcmp(sh, rows[i].sh_copy)) { printf("FAIL nul.SHCopyKeyW.%s: %lu, %s\n", rows[i].row, r, sh); fails++; }
        if (qc || strcmp(query, rows[i].query)) { printf("FAIL nul.reg_query_s.%s: %lu, %.700s\n", rows[i].row, qc, query); fails++; }
        if (rc != rows[i].reg || strcmp(copy, rows[i].reg_copy) || strcmp(reg, rc ? NOT_THERE : DONE)) { printf("FAIL nul.reg_copy_s.%s: %lu, %s, %s\n", rows[i].row, rc, copy, reg); fails++; }
        CHECK(end(start(L"reg query HKCU\\" WALK L"\\P /s /v v")) == 0); int found = 0; for (const char *q = out; (q = strstr(q, "REG_DWORD")); q++) found++;
        CHECK(found == (i == 0 ? 4 : i == 6 ? 5 : i > 2 ? 3 : 1));
    }
}
static void counted(void) { counted_rows(0, 4); }
static void counted_rest(void)
{
    counted_rows(4, 7);
    /* SHDeleteKey ends too, and nothing of the key stays */
    HANDLE c; HKEY p = make(CU, WALK L"\\Q"); CHECK(c = nt_key(p, L"\0x", 2, 1, 1)); CloseHandle(c); RegCloseKey(p); CHECK(!SHDeleteKeyW(CU, WALK L"\\Q")); CHECK(!there(WALK L"\\Q"));
    RegDeleteTreeW(CU, WALK);
}
/* a link that leads back into the tree. reg copy goes on until the registry's depth limit ends it, and then with the rest (reg_copy.link_to_the_tree_itself);
 * where Windows never ends (two such links, a destination below what the link leads to; reg_query_s.link_to_the_tree_itself: stopped after 4 s) this does */
static void cycle_rows(void)
{
#define ROUND L"HKLM\\" DEL L"\\t"
#define RO "HKEY_LOCAL_MACHINE\\SYSTEM\\W1440del\\t"
#define VX "|    v    REG_SZ    x||"
    for (int two = 0; two < 2; two++) {
        char is[600], t[1000]; WCHAR deep[400] = DEL L"\\c"; DWORD code; HKEY k;
        put_text(LM, DEL L"\\t", L"v", L"x"); put_text(LM, DEL L"\\t\\a\\x", L"v", L"x"); put_text(LM, DEL L"\\t\\z", L"v", L"x");
        put_link(LM, DEL L"\\t\\m", L"\\Registry\\Machine\\" DEL L"\\t"); if (two) put_link(LM, DEL L"\\t\\n", L"\\Registry\\Machine\\" DEL L"\\t");
        code = end(start(L"reg copy " ROUND L" HKLM\\" DEL L"\\c /s /f"));
        if (code != (DWORD)two || !strstr(out, two ? "ERROR: " : "The operation completed successfully.")) { printf("FAIL round.reg_copy %d: %lu, %s\n", two, code, out); fails++; }
        for (int i = 0; i < 20; i++, wcscat(deep, L"\\m")) {   /* every level is whole */
            WCHAR b[500]; swprintf(b, 500, L"%ls\\a", deep); is[0] = 0; tree(LM, b, is); swprintf(b, 500, L"%ls\\z", deep); tree(LM, b, is);
            if (strcmp(is, "0v{ x=1v{}}1v{}")) { printf("FAIL round.reg_copy %d, level %d: %s\n", two, i, is); fails++; break; }
        }
        code = end(start(L"reg query " ROUND L" /s")); one_line(t, 1000);
        if (code || strcmp(t, two ? "|" RO VX RO "\\a||" RO "\\a\\x" VX RO "\\m|" RO "\\n|" RO "\\z" VX : "|" RO VX RO "\\a||" RO "\\a\\x" VX RO "\\m|" RO "\\z" VX)) { printf("FAIL round.reg_query_s %d: %lu, %.900s\n", two, code, t); fails++; }
        CHECK(!end(start(L"reg query " ROUND L" /s /v v"))); one_line(t, 1000); CHECK(!strcmp(t, "|" RO VX RO "\\a\\x" VX RO "\\z" VX "End of search: 3 match(es) found.|"));
        CHECK(!end(start(L"reg export " ROUND L" C:\\windows\\temp\\w1440n.reg /y"))); CHECK(load(L"C:\\windows\\temp\\w1440n.reg")); one_line(t, 1000);
        const char *body = strchr(t, '['); if (!body || strcmp(body, "[" RO "]|\"v\"=\"x\"||[" RO "\\a]||[" RO "\\a\\x]|\"v\"=\"x\"||[" RO "\\z]|\"v\"=\"x\"||")) { printf("FAIL round.reg_export: %s\n", t); fails++; }
        is[0] = 0; tree(LM, DEL L"\\t", is); CHECK(!strcmp(is, two ? "1v{ a=0v{ x=1v{}} m=LINK n=LINK z=1v{}}" : "1v{ a=0v{ x=1v{}} m=LINK z=1v{}}"));
        /* the copy is in what the link leads to */
        put_link(LM, DEL L"\\t\\b", L"\\Registry\\Machine\\" DEL); CHECK(!RegDeleteTreeW(LM, DEL L"\\c"));
        CHECK(end(start(L"reg copy " ROUND L" HKLM\\" DEL L"\\zc /s /f")) == 1);
        CHECK(!RegOpenKeyExW(LM, DEL, 0, KEY_ALL_ACCESS, &k)); CHECK(!RegDeleteTreeW(k, NULL)); RegCloseKey(k);
        RegDeleteTreeW(LM, DEL);
    }
}
/* a value that grows between the question for the sizes and its reading: the thread that calls the function is stopped there */
static struct { volatile LONG calls, bad, stop; LONG last; int copy; HKEY from, to; } sized;
static DWORD WINAPI sized_calls(void *arg)
{
    (void)arg;
    while (!sized.stop) {
        char name[100]; DWORD n = 100, d; LONG r = sized.copy ? SHCopyKeyW(sized.from, NULL, sized.to, 0) : SHEnumValueA(sized.from, 100, name, &n, NULL, NULL, &d);
        if (r) { sized.last = r; sized.bad++; }
        InterlockedIncrement(&sized.calls);
    }
    return 0;
}
static BOOL called_again(void) { LONG c = sized.calls; for (ULONGLONG end = GetTickCount64() + 2000; sized.calls == c; ) if (GetTickCount64() > end) return FALSE; return TRUE; }
static BOOL v9_back(void) { for (ULONGLONG end = GetTickCount64() + 2000; RegQueryValueExW(sized.to, L"v9", NULL, NULL, NULL, NULL); ) if (GetTickCount64() > end) return FALSE; return TRUE; }
static void resize_rows(void)
{
    static BYTE b[1000]; DWORD size = 10; WCHAR w[20]; CONTEXT c;
    for (int i = 0; i < 100; i++) { swprintf(w, 20, L"v%d", i); put_dword(CU, WALK L"\\P", w, 7); }   /* (v9 is copied long before the last one, grows) */
    sized.from = make(CU, WALK L"\\P"); sized.to = make(CU, WALK L"\\C"); CHECK(!RegSetValueExW(sized.from, L"grows", 0, REG_BINARY, b, size));
    for (sized.copy = 1; sized.copy >= 0; sized.copy--) {
        sized.stop = sized.bad = 0; HANDLE t = CreateThread(NULL, 0, sized_calls, NULL, 0, NULL); BOOL in_time = called_again();
        for (int i = 0; in_time && i < (sized.copy ? 5 : 100); i++) {
            if (sized.copy) { CHECK(!RegDeleteValueW(sized.to, L"v9")); in_time = v9_back(); }
            else in_time = called_again();
            CHECK(SuspendThread(t) == 0); c.ContextFlags = CONTEXT_CONTROL; CHECK(GetThreadContext(t, &c));   /* (it stands still when that is back) */
            CHECK(!RegSetValueExW(sized.from, L"grows", 0, REG_BINARY, b, size += sized.copy ? 100 : 1)); CHECK(ResumeThread(t) == 1);
        }
        sized.stop = 1; CHECK(in_time); CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0); CloseHandle(t);
        if (sized.bad) { printf("FAIL a value that grows: %s failed %ld times, %ld\n", sized.copy ? "SHCopyKeyW" : "SHEnumValueA", sized.bad, sized.last); fails++; }
    }
    RegCloseKey(sized.from); RegCloseKey(sized.to); RegDeleteTreeW(CU, WALK);
}

static void delete_va(void) { CHECK(!RegDeleteKeyW(CU, BASE L"\\va")); }
#define KEY "HKCU\\Software\\W1440\\"
#define T(s) L"C:\\windows\\temp\\w1440" s
static void regexe(void)
{
    struct program q[9], p[3]; HKEY k; WCHAR b[300], c[300]; static BYTE big[200000], back[200000]; DWORD t, n;
    /* everything, as it is in a new prefix (sweep159 whole.*): with the performance keys (Perflib\009: two values) and SAM, without
     * SAM\SAM and SECURITY, which only the system may open; a query names these two */
    q[0] = start(L"reg export HKLM\\SOFTWARE C:\\windows\\temp\\w1440g.reg /y");
    q[1] = start(L"reg export HKLM C:\\windows\\temp\\w1440h.reg /y");
    q[2] = start(L"C:\\windows\\regedit.exe /s /e C:\\windows\\temp\\w1440i.reg");
    q[3] = start(L"reg query HKLM /s");
#define NT "\\Microsoft\\Windows NT\\CurrentVersion\\"
#define WHOLE() (strstr(out, NT "Perflib") && strstr(out, "Costly") && (sizeof(void *) == 4 /* (not in this view) */ || strstr(out, NT "ProfileList")))
    CHECK(end(q[0]) == 0); CHECK(load(T("g.reg")) && WHOLE());
#define CLOSED() (strstr(out, "[HKEY_LOCAL_MACHINE\\SAM]") && !strstr(out, "\\SAM\\SAM") && !strstr(out, "HKEY_LOCAL_MACHINE\\SECURITY"))
    CHECK(end(q[1]) == 0); CHECK(load(T("h.reg")) && CLOSED() && WHOLE() && strstr(out, "\\CurrentControlSet\\Control\\"));
    CHECK(end(q[2]) == 0); CHECK(load(T("i.reg")) && CLOSED() && WHOLE() && strstr(out, "[HKEY_CURRENT_USER\\"));
    CHECK(end(q[3]) == 0); CHECK(strstr(out, "\nHKEY_LOCAL_MACHINE\\SAM\\SAM\n") || strstr(out, "\nHKEY_LOCAL_MACHINE\\SAM\\SAM\r")); CHECK(strstr(out, "\nHKEY_LOCAL_MACHINE\\SECURITY") && !strstr(out, "HKEY_LOCAL_MACHINE\\SECURITY\\") && !strstr(out, "ERROR"));
    CHECK(WHOLE() && strstr(out, "\\CurrentControlSet\\Control\\"));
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
    put_dword(CU, BASE L"\\den\\k2", L"v", 1);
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
    /* a key that may not be opened is left out, also by regedit and a search; a copy fails, a query names it (reg_rows) */
#define WITHOUT_K1() (strstr(out, "\\den\\k0") && !strstr(out, "\\den\\k1") && strstr(out, "\\den\\k2"))
    CHECK(end(q[3]) == 0); CHECK(load(T("e.reg")) && WITHOUT_K1());
    CHECK(end(q[4]) == 0); CHECK(load(T("f.reg")) && WITHOUT_K1());
    CHECK(end(q[5]) == 1);
    CHECK(end(q[6]) == 0); CHECK(strstr(out, "\\den\\k1") && strstr(out, "\\den\\k2"));
    CHECK(end(q[7]) == 0); CHECK(strstr(out, "\\den\\k2"));
    /* a key deleted between its opening and its listing has no values: no error */
    CHECK(end_ask(q[8], "(Yes/No)?", delete_va) == 0);
    /* a root's own rights are looked at when it is listed, not when it is opened */
    static BYTE own[4096]; DWORD size = sizeof own; CHECK(!RegGetKeySecurity(HKEY_CLASSES_ROOT, DACL_SECURITY_INFORMATION, own, &size));
    CHECK(!set_access(HKEY_CLASSES_ROOT, NULL, DENIED));
    CHECK(end(start(L"reg query HKCR")) == 1);
    CHECK(!set_access(HKEY_CLASSES_ROOT, NULL, ALLOWED)); CHECK(!RegSetKeySecurity(HKEY_CLASSES_ROOT, DACL_SECURITY_INFORMATION, own));   /* what is made below inherits again */
    reg_rows();
    classes_rows(); callers(); link_in_a_part(); link_rows();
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
enum { ROLLBACK, CLASS_BACK, CLASS, SERVICE, APPEND, APPEND_OFTEN };   /* deletes HKCU\Software\W1440\msi and fails; deletes a class and fails; deletes it; deletes a service; adds to a list and a variable */
/* HKCU\Software\W1440\msi\<name>, a counted name: made with a value whose name holds a NUL too, or read again */
static LONG hidden(const WCHAR *name, DWORD chars, BOOL make_it)
{
    LONG (WINAPI *create)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtCreateKey");
    LONG (WINAPI *open)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtOpenKey");
    LONG (WINAPI *set)(HANDLE, UNICODE_STRING *, ULONG, ULONG, const void *, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtSetValueKey");
    LONG (WINAPI *query)(HANDLE, UNICODE_STRING *, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtQueryValueKey");
    HKEY parent = make(CU, BASE L"\\msi"); HANDLE k = NULL; BYTE b[100]; ULONG n; LONG r;
    UNICODE_STRING key = { chars * 2, chars * 2, (WCHAR *)name }, value = { 6, 6, (WCHAR *)L"v\0w" }; OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &key, 0, parent, NULL);
    if (make_it) { if (!(r = create(&k, KEY_ALL_ACCESS, &oa, 0, NULL, 0, NULL))) r = set(k, &value, 0, REG_BINARY, name, chars * 2); }
    else if (!(r = open(&k, KEY_READ, &oa))) { r = query(k, &value, 2, b, sizeof b, &n); if (!r && (*(ULONG *)(b + 8) != chars * 2 || memcmp(b + 12, name, chars * 2))) r = -1; }
    if (k) RegCloseKey((HKEY)k);
    RegCloseKey(parent);
    return r;
}
static struct { int root; char key[200]; } gone = { 0, "w1440cls" };   /* what CLASS and CLASS_BACK delete */
static void build_package(const char *file, int kind)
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
    if (kind == ROLLBACK) sql(db, "INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', 1, 'Software\\W1440\\msi', '-', 'C')");
    if (kind == CLASS || kind == CLASS_BACK) { char q[400]; snprintf(q, 400, "INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', %d, '%s', '-', 'C')", gone.root, gone.key); sql(db, q); }
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Fail', 19, 'fails')");
    static const char *const seq[] = { "'CostInitialize', 800", "'FileCost', 900", "'CostFinalize', 1000", "'InstallValidate', 1400", "'InstallInitialize', 1500", "'RemoveRegistryValues', 2600", "'InstallExecute', 6400", "'InstallFinalize', 6600", "'Fail', 6500" };
    if (kind == SERVICE) {
        sql(db, "CREATE TABLE `ServiceControl` (`ServiceControl` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL LOCALIZABLE, `Event` SHORT NOT NULL, `Arguments` CHAR(255), `Wait` SHORT, `Component_` CHAR(72) NOT NULL PRIMARY KEY `ServiceControl`)");
        sql(db, "INSERT INTO `ServiceControl` (`ServiceControl`, `Name`, `Event`, `Wait`, `Component_`) VALUES ('s', 'W1440svc', 8, 1, 'C')");
        sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('DeleteServices', 2000)");
    }
    if (kind >= APPEND) {
        sql(db, "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` CHAR(0) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)");
        sql(db, "CREATE TABLE `Environment` (`Environment` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL LOCALIZABLE, `Value` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Environment`)");
        for (int i = 0; i < (kind == APPEND ? 1 : 2000); i++) {
            char q[300];
            snprintf(q, 300, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('a%d', 1, 'Software\\W1440\\%s', 'list', '[~]new', 'C')", i, kind == APPEND ? "add" : "grow"); sql(db, q);
            snprintf(q, 300, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('e%d', '=-%s', '[~];new%.0d', 'C')", i, kind == APPEND ? "W1440VAR" : "W1440GROW", i); sql(db, q);
        }
        sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('WriteEnvironmentStrings', 5200)");
        sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('WriteRegistryValues', 5300)");
    }
    for (int i = 0; i < (kind <= CLASS_BACK ? 9 : 8); i++) { char q[300]; snprintf(q, 300, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (%s)", seq[i]); sql(db, q); }
    CHECK(!MsiGetSummaryInformationA(db, NULL, 10, &si));
    MsiSummaryInfoSetPropertyA(si, 7, VT_LPSTR, 0, NULL, "Intel;1033"); MsiSummaryInfoSetPropertyA(si, 9, VT_LPSTR, 0, NULL, "{11111440-0000-0000-0000-000000000002}");
    MsiSummaryInfoSetPropertyA(si, 14, VT_I4, 200, NULL, NULL); MsiSummaryInfoSetPropertyA(si, 15, VT_I4, 0, NULL, NULL);
    CHECK(!MsiSummaryInfoPersist(si)); MsiCloseHandle(si);
    CHECK(!MsiDatabaseCommit(db)); MsiCloseHandle(db);
}
/* what is there when the caller may write a key and not read it is not lost */
#define UNREADABLE L"D:P(D;;0x1;;;WD)(A;;KA;;;WD)"
/* a value that the installer only adds to: short, then at once long, and still the old one with something added? */
struct grow { const WCHAR *path, *name; DWORD type; volatile LONG stop, changes, lost; };
static DWORD WINAPI grow(void *arg)
{
    struct grow *g = arg; WCHAR b[300], back[4000]; LARGE_INTEGER f, t, u; HKEY k = make(CU, g->path);
    for (int i = 0; i < 300; i++) b[i] = 'x';
    memcpy(b, L"old", 8);
    if (g->type == REG_SZ) b[3] = ';';
    QueryPerformanceFrequency(&f);
    while (!g->stop) {
        DWORD n = sizeof back;
        if (!RegQueryValueExW(k, g->name, NULL, NULL, (BYTE *)back, &n) && memcmp(back, L"old", 6)) g->lost++;
        RegSetValueExW(k, g->name, 0, g->type, (const BYTE *)b, 200); RegSetValueExW(k, g->name, 0, g->type, (const BYTE *)b, 600);
        g->changes++;
        QueryPerformanceCounter(&t); do QueryPerformanceCounter(&u); while (u.QuadPart - t.QuadPart < f.QuadPart / 50000);
    }
    RegCloseKey(k);
    return 0;
}
static void msi_unreadable(void)
{
    static const char SVC[] = "C:\\windows\\temp\\w1440s.msi", ADD[] = "C:\\windows\\temp\\w1440t.msi";
    HKEY k; SC_HANDLE scm, s; UINT r;
    /* a service is deleted, also when a key below it is the system's alone */
#define SVCKEY L"SYSTEM\\CurrentControlSet\\Services\\W1440svc"
    build_package(SVC, SERVICE);
    CHECK((scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS)) != NULL);
    CHECK((s = CreateServiceW(scm, L"W1440svc", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, 0, L"C:\\none.exe", NULL, NULL, NULL, NULL, NULL)) != NULL);
    CloseServiceHandle(s);
    RegCloseKey(make(LM, SVCKEY L"\\Security2"));
    CHECK(!set_access(LM, SVCKEY L"\\Security2", L"D:P(A;;KA;;;SY)"));
    CHECK(MsiInstallProductA(SVC, "ALLUSERS=1") == ERROR_SUCCESS);
    CHECK(!OpenServiceW(scm, L"W1440svc", SERVICE_QUERY_CONFIG) && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(RegOpenKeyExW(LM, SVCKEY, 0, READ_CONTROL, &k) == ERROR_FILE_NOT_FOUND);
    CloseServiceHandle(scm);

    /* a list and a variable that something is added to */
    build_package(ADD, APPEND);
    k = make(CU, BASE L"\\add"); CHECK(!RegSetValueExW(k, L"list", 0, REG_MULTI_SZ, (const BYTE *)L"old\0", 10)); RegCloseKey(k);
    put_text(CU, L"Environment", L"W1440VAR", L"old");
    CHECK(!set_access(CU, BASE L"\\add", UNREADABLE)); CHECK(!set_access(CU, L"Environment", UNREADABLE));
    MsiInstallProductA(ADD, NULL);
    CHECK(!set_access(CU, BASE L"\\add", ALLOWED)); CHECK(!set_access(CU, L"Environment", ALLOWED));
    CHECK(is_value(CU, BASE L"\\add", L"list", L"old\0", 5)); CHECK(is_value(CU, L"Environment", L"W1440VAR", L"old", 4));
    CHECK(MsiInstallProductA(ADD, NULL) == ERROR_SUCCESS);
    CHECK(is_value(CU, BASE L"\\add", L"list", L"old\0new\0", 9)); CHECK(is_value(CU, L"Environment", L"W1440VAR", L"old;new", 8));

    /* ... also while they grow (their size is asked for, then they are read) */
    build_package(ADD, APPEND_OFTEN);
    k = make(CU, BASE L"\\grow"); CHECK(!RegSetValueExW(k, L"list", 0, REG_MULTI_SZ, (const BYTE *)L"old\0", 10)); RegCloseKey(k); put_text(CU, L"Environment", L"W1440GROW", L"old");
    static struct grow g[2] = { { BASE L"\\grow", L"list", REG_MULTI_SZ }, { L"Environment", L"W1440GROW", REG_SZ } };
    HANDLE t[2] = { CreateThread(NULL, 0, grow, &g[0], 0, NULL), CreateThread(NULL, 0, grow, &g[1], 0, NULL) };
    CHECK(MsiInstallProductA(ADD, NULL) == ERROR_SUCCESS);
    g[0].stop = g[1].stop = 1; WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CHECK(g[0].changes > 100 && !g[0].lost); CHECK(g[1].changes > 100 && !g[1].lost);

    /* the list of sources */
#define SOURCES L"Software\\Classes\\Installer\\Products\\04411111000000000000000000BB0000\\SourceList"
    put_text(LM, SOURCES L"\\Net", L"1", L"\\\\old\\one\\");
    CHECK(!set_access(LM, SOURCES L"\\Net", UNREADABLE));
    r = MsiSourceListAddSourceExW(L"{11111440-0000-0000-0000-000000BB0000}", NULL, MSIINSTALLCONTEXT_MACHINE, MSISOURCETYPE_NETWORK, L"\\\\new\\one\\", 0);
    CHECK(!set_access(LM, SOURCES L"\\Net", ALLOWED));
    CHECK(is_value(LM, SOURCES L"\\Net", L"1", L"\\\\old\\one\\", 11));
    CHECK(r == ERROR_SUCCESS ? is_value(LM, SOURCES L"\\Net", L"2", L"\\\\new\\one\\", 11) : r == ERROR_ACCESS_DENIED);
}
static void msi(void)
{
    static const char PKG[] = "C:\\windows\\temp\\w1440.msi";
    static WCHAR deep[400] = BASE L"\\msi\\k000"; static BYTE big[100000]; HKEY k; WCHAR b[400]; DWORD n;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    msi_unreadable();
    /* a class of an installation for the user: the user's part goes and the machine's stays whole; a rollback brings back what went */
    for (int i = 0; i < 3; i++) {
        char user[600] = "", machine[600] = "";
        build_package(PKG, i ? CLASS : CLASS_BACK); put_class(LM, CLS); if (i < 2) put_class(CU, CLS);
        CHECK(MsiInstallProductA(PKG, NULL) == (i ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE)); tree(CU, CLS, user); tree(LM, CLS, machine);
        if (strcmp(user, i ? "GONE" : U0) || strcmp(machine, i < 2 ? M0 : "GONE")) { printf("FAIL RemoveRegistry of a class, %d: HKCU=%s HKLM=%s\n", i, user, machine); fails++; }
        RegDeleteTreeW(CU, CLS); RegDeleteTreeW(LM, CLS);
    }
    /* what cannot be deleted is not emptied: the user's own hive; a hive loaded from a file is let go, the file stays whole (bug: emptied through a handle, then deleted) */
    {
        WCHAR *sid = user_sid(); const WCHAR *hive = L"C:\\windows\\temp\\w1440.dat"; BOOLEAN was;
        BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "RtlAdjustPrivilege");
        priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was); DeleteFileW(hive);
        put_text(CU, BASE L"\\hive\\sub", L"v", L"whole"); k = make(CU, BASE L"\\hive"); CHECK(!RegSaveKeyW(k, hive, NULL)); RegCloseKey(k);
        for (int i = 0; i < 3; i++) {
            const HKEY root = i == 1 ? LM : HKEY_USERS;
            gone.root = i == 1 ? 2 : 3; snprintf(gone.key, sizeof gone.key, "%ls", i ? L"W1440hive" : sid); build_package(PKG, CLASS);
            if (i) { CHECK(!RegLoadKeyW(root, L"W1440hive", hive)); CHECK(is_value(root, L"W1440hive\\sub", L"v", L"whole", 6)); }
            CHECK(MsiInstallProductA(PKG, NULL) == ERROR_SUCCESS); CHECK(is_value(CU, BASE L"\\hive\\sub", L"v", L"whole", 6));
            if (i) { RegUnLoadKeyW(root, L"W1440hive"); CHECK(!RegLoadKeyW(root, L"W1440hive", hive)); CHECK(is_value(root, L"W1440hive\\sub", L"v", L"whole", 6)); CHECK(!RegUnLoadKeyW(root, L"W1440hive")); }
        }
        LocalFree(sid);
    }
    build_package(PKG, ROLLBACK);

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

    /* names with a NUL (as copy protections make them) and links are kept as they are; both led to the same keys again (bug: endless) */
    {
        const WCHAR *const names[] = { L"\0x", L"\0y", L"k0\0z" }; const DWORD chars[] = { 2, 2, 4 }; WCHAR *sid = user_sid(); char is[200] = "";
        RegDeleteTreeW(CU, BASE L"\\msi"); put_text(CU, BASE L"\\msi\\k0\\in", L"v", L"plain"); put_text(CU, BASE L"\\out\\in", L"v", L"x");
        for (int i = 0; i < 3; i++) CHECK(!hidden(names[i], chars[i], TRUE));
        swprintf(b, 400, L"\\Registry\\User\\%ls\\" BASE L"\\msi", sid); put_link(CU, BASE L"\\msi\\loop", b); put_link(CU, BASE L"\\msi\\loop2", b);
        swprintf(b, 400, L"\\Registry\\User\\%ls\\" BASE L"\\out", sid); put_link(CU, BASE L"\\msi\\link", b); LocalFree(sid);
        /* a key is no link because it has a link's value (bug: its subkeys were lost and it became a link); a link's value may be written in any case */
        static const WCHAR *const plain[] = { BASE L"\\msi\\full", BASE L"\\msi\\empty" }; const DWORD len = (DWORD)wcslen(b);
        put_text(CU, BASE L"\\msi\\full\\in", L"v", L"kept");
        for (int i = 0; i < 2; i++) { k = make(CU, plain[i]); CHECK(!RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (const BYTE *)b, len * 2)); RegCloseKey(k); }
        CHECK(!RegCreateKeyExW(CU, BASE L"\\msi\\lower", 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL)); CHECK(!RegSetValueExW(k, L"symboliclinkvalue", 0, REG_LINK, (const BYTE *)b, len * 2)); RegCloseKey(k);
        CHECK(is_value(CU, BASE L"\\msi\\lower\\in", L"v", L"x", 2));
        CHECK(MsiInstallProductA(PKG, NULL) == ERROR_INSTALL_FAILURE);
        for (int i = 0; i < 3; i++) CHECK(!hidden(names[i], chars[i], FALSE));
        CHECK(is_value(CU, BASE L"\\msi\\k0\\in", L"v", L"plain", 6)); CHECK(is_value(CU, BASE L"\\msi\\link\\in", L"v", L"x", 2)); CHECK(is_value(CU, BASE L"\\msi\\loop2\\k0\\in", L"v", L"plain", 6));
        CHECK(is_value(CU, BASE L"\\msi\\full\\in", L"v", L"kept", 5)); CHECK(is_value(CU, BASE L"\\msi\\lower\\in", L"v", L"x", 2)); CHECK(drop_link(CU, BASE L"\\msi\\lower"));
        for (int i = 0; i < 2; i++) CHECK(is_value(CU, plain[i], L"SymbolicLinkValue", b, len));   /* (not where it leads) */
        CHECK(drop_link(CU, BASE L"\\msi\\loop")); CHECK(drop_link(CU, BASE L"\\msi\\loop2")); CHECK(drop_link(CU, BASE L"\\msi\\link")); tree(CU, BASE L"\\out", is); CHECK(!strcmp(is, "0v{ in=1v{}}"));
        RegDeleteTreeW(CU, BASE L"\\msi"); RegDeleteTreeW(CU, BASE L"\\out");
    }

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

/* a link that cannot be brought back whole is told in the installer's log */
static int odd_link(void)
{
    static const char PKG[] = "C:\\windows\\temp\\w1440.msi", LOG[] = "C:\\windows\\temp\\w1440.log";
    char is[600] = ""; tree(CU, BASE L"\\msi\\odd", is); CHECK(!strcmp(is, "LINK"));
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL); build_package(PKG, ROLLBACK); CHECK(!MsiEnableLogA(INSTALLLOGMODE_VERBOSE, LOG, 0));
    CHECK(MsiInstallProductA(PKG, NULL) == ERROR_INSTALL_FAILURE); MsiEnableLogA(0, NULL, 0);
    HANDLE f = CreateFileA(LOG, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0; BOOL told = FALSE;
    CHECK(ReadFile(f, out, sizeof out - 1, &n, NULL)); CloseHandle(f);
    if (n > 1 && (BYTE)out[0] == 0xFF) { for (DWORD i = 0; i < n / 2; i++) out[i] = (char)((WCHAR *)out)[i]; n /= 2; }
    out[n] = 0;
    for (char *l = strtok(out, "\r\n"); l; l = strtok(NULL, "\r\n")) told |= strstr(l, "W1440\\msi\\odd") && strstr(l, "could not be restored");
    CHECK(told);
    if (!fails) puts("ODD LINK OK");
    return fails != 0;
}

/* ---- crypt32 */
#define CERTS L"Software\\Microsoft\\SystemCertificates"
static int stores;
static BOOL WINAPI store_cb(const void *name, DWORD flags, PCERT_SYSTEM_STORE_INFO info, void *res, void *arg)
{
    (void)flags; (void)info; (void)res; (void)arg;
    stores++;
    if (!wcsncmp(name, L"Zz", 2)) see(_wtoi((const WCHAR *)name + 2));
    return TRUE;
}
static BOOL WINAPI physical_cb(const void *sys, DWORD flags, LPCWSTR name, PCERT_PHYSICAL_STORE_INFO info, void *res, void *arg)
{
    (void)sys; (void)flags; (void)res; (void)arg;
    if (name[0] == 'p') see(_wtoi(name + 1));
    if (name[0] == 'o') { const char *p = info->pszOpenStoreProvider; seen[_wtoi(name + 1)] = HIWORD(p) && strspn(p, "o") == strlen(p) ? (BYTE)strlen(p) : 99; }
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
/* after a change that failed because another program had the lock, HKLM is read as before (bug: every list was an error until the next change) */
static void read_machine(void)
{
    IEnumDMO *e = NULL; HRESULT hr = DMOEnum(&NIL, DMO_ENUMF_INCLUDE_KEYED, 0, NULL, 0, NULL, &e);
    if (hr != S_OK) { printf("FAIL DMOEnum: %#lx\n", hr); fails++; } else IEnumDMO_Release(e);
    CHECK(CertEnumSystemStore(CERT_SYSTEM_STORE_LOCAL_MACHINE, NULL, NULL, store_cb));
    HKEY k; CHECK(RegOpenKeyExW(LM, L"Software\\Microsoft\\EnterpriseCertificates", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(CertEnumSystemStore(CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE, NULL, NULL, store_cb));
}
#define TELL(i) CloseHandle(CreateFileA(f[i], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL))
static char f[5][300];
static DWORD WINAPI let_go(void *arg) { (void)arg; Sleep(100); TELL(4); return 0; }
static int held_lock(const char *dir, BOOL new)
{
    HKEY k;
    for (int i = 0; i < 5; i++) snprintf(f[i], 300, "%s\\%s", dir, (const char *const[]){ "ask", "held", "free", "freed", "go" }[i]);
#define HEARD(i) ({ int t = 0; while (GetFileAttributesA(f[i]) == INVALID_FILE_ATTRIBUTES && t++ < 1000) Sleep(10); t < 1000; })
    CoInitialize(NULL);
    read_machine(); CHECK(!fails);
    TELL(0); CHECK(HEARD(1));
    CHECK(RegCreateKeyExW(LM, L"Software\\W1440held", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) != ERROR_SUCCESS);
    TELL(2); CHECK(HEARD(3));
    HANDLE t = CreateThread(NULL, 0, let_go, NULL, 0, NULL);
    if (new) CHECK(is_value(LM, L"Software\\W1440held", L"v", L"new", 4));   /* (bug: after the time-out no read waited for the lock any more) */
    read_machine(); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    if (!fails) puts("HELD LOCK OK");
    return fails != 0;
}
/* a user.reg that cannot be read is not one that may not be read: a host is Internet and localhost the intranet, as without a zone map */
static int unread_user(void)
{
    static const struct { const WCHAR *url; DWORD zone; } want[] = { { L"http://other1440.example/", 3 }, { L"http://localhost/", 1 }, { L"file:///C:/x.htm", 0 } };
    IInternetSecurityManager *sm = NULL; HKEY k;
    CHECK(RegOpenKeyExW(CU, L"Software\\W1440user", 0, KEY_READ, &k));   /* (made before) */
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK);
    for (int i = 0; i < 3; i++) {
        DWORD z = 99; HRESULT hr = IInternetSecurityManager_MapUrlToZone(sm, want[i].url, &z, 0);
        if (hr != S_OK || z != want[i].zone) { printf("FAIL unreadable user.reg: %ls gives %#lx, zone %ld\n", want[i].url, hr, z); fails++; }
    }
    IInternetSecurityManager_Release(sm);
    if (!fails) puts("UNREAD USER OK");
    return fails != 0;
}
static void crypt(void)
{
    WCHAR b[400]; BYTE id[4]; GUID g; DWORD n;
    make_keys(CU, CERTS, L"Zz%02d", 60);
    storm(CU, CERTS, L"0s%d");
    RUNS("CertEnumSystemStore") memset(seen, 0, 60); bad = !CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, store_cb) || missing(60) || twice(60); END
    /* Win11 26100, sweep156 enum.CertEnumSystemStore.{CurrentUser,LocalMachine}.{normal,key_denied,identification_level,anonymous} */
    RegCloseKey(make(LM, CERTS));
    for (int i = 0; i < 8; i++) {
        static const struct { const char *row; int who; BOOL deny; } rows[] = { { "normal", NORMAL, FALSE }, { "key_denied", NORMAL, TRUE }, { "identification_level", IDENTIFICATION, FALSE }, { "anonymous", ANONYMOUS, FALSE } };
        const int lm = i / 4, row = i % 4; struct denied d; stores = 0;
        if (lm && row == 1) continue;
        if (rows[row].deny) deny(&d, CERTS);
        become(rows[row].who); SetLastError(0);
        BOOL ok = CertEnumSystemStore(lm ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, store_cb); DWORD e = GetLastError();
        RevertToSelf();
        if (rows[row].deny) allow(&d);
        if (row ? ok || e != ERROR_ACCESS_DENIED || stores : !ok || !stores) { printf("FAIL enum.CertEnumSystemStore.%s.%s: %d, error %lu, %d stores\n", lm ? "LocalMachine" : "CurrentUser", rows[row].row, ok, e, stores); fails++; }
    }
    /* (CertEnumPhysicalStore: not recorded) */
    make_keys(CU, CERTS L"\\Phys1440\\PhysicalStores", L"p%02d", 60);
    storm(CU, CERTS L"\\Phys1440\\PhysicalStores", L"a%d");
    RUNS("CertEnumPhysicalStore") memset(seen, 0, 60); bad = !CertEnumPhysicalStore(L"Phys1440", CERT_SYSTEM_STORE_CURRENT_USER, NULL, physical_cb) || missing(60) || twice(60); END
    CHECK(!set_access(CU, CERTS L"\\Phys1440\\PhysicalStores", DENIED));
    memset(seen, 0, 60);
    CHECK(CertEnumPhysicalStore(L"Phys1440", CERT_SYSTEM_STORE_CURRENT_USER, NULL, physical_cb)); CHECK(missing(60) == 60);
    CHECK(!set_access(CU, CERTS L"\\Phys1440\\PhysicalStores", ALLOWED));

    /* texts of an odd number of bytes: read to their end and no further */
    static const DWORD odd[] = { 3, 23, 27, 39 }; static BYTE provider[40];
    for (int i = 0; i < 40; i++) provider[i] = i % 2 ? 0 : 'o';
    for (int i = 0; i < 4; i++) { swprintf(b, 400, CERTS L"\\Odd1440\\PhysicalStores\\o%d", i); HKEY k = make(CU, b); CHECK(!RegSetValueExW(k, L"OpenStoreProvider", 0, REG_SZ, provider, odd[i])); RegCloseKey(k); }
    memset(seen, 0, 60); CHECK(CertEnumPhysicalStore(L"Odd1440", CERT_SYSTEM_STORE_CURRENT_USER, NULL, physical_cb));
    for (int i = 0; i < 4; i++) if (seen[i] != (odd[i] + 1) / 2) { printf("FAIL OpenStoreProvider of %lu bytes gives %d characters\n", odd[i], seen[i]); fails++; }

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
    CHECK(!set_access(ROOT_, L"DirectShow\\MediaObjects\\Categories", DENIED));
    CHECK(DMOUnregister(&X, &LOW) == S_FALSE); CHECK(!RegOpenKeyExW(ROOT_, b, 0, KEY_READ, &k)); RegCloseKey(k);
    CHECK(!set_access(ROOT_, L"DirectShow\\MediaObjects\\Categories", ALLOWED));
    {
        WCHAR c[400]; swprintf(c, 400, L"%ls\\Categories\\z\\%ls", MO, x + 1);
        CHECK(!set_access(ROOT_, c, DENIED));
        CHECK(DMOUnregister(&X, &LOW) == S_FALSE); CHECK(!RegOpenKeyExW(ROOT_, b, 0, KEY_READ, &k)); RegCloseKey(k);
        CHECK(!set_access(ROOT_, c, ALLOWED));
    }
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
    {   /* a longer name than the old buffer had room for ended the list */
        WCHAR c[400]; swprintf(c, 400, L"%ls\\!", b); for (int i = 0; i < 100; i++) wcscat(c, L"2");
        RegCloseKey(make(LM, c));
    }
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
    /* what cannot be read counts as not there, also what a class requires (Windows' answer is not recorded for a class) */
    CLSIDFromString(L"{FFFF0000-0000-0000-0000-000000000000}", &last);
    swprintf(b, 400, L"Software\\Classes\\CLSID\\{FFFF0000-0000-0000-0000-000000000000}\\Required Categories\\%ls", x); RegCloseKey(make(CU, b));
    *wcsrchr(b, '\\') = 0;
    CHECK(ICatInformation_IsClassOfCategories(ci, &last, 1, (CATID *)&CAT, 1, (CATID *)&CAT) == S_OK);
    CHECK(!set_access(CU, b, DENIED));
    CHECK(ICatInformation_IsClassOfCategories(ci, &last, 1, (CATID *)&CAT, 0, NULL) == S_OK);
    CHECK(!set_access(CU, b, ALLOWED));
    CHECK(ICatInformation_IsClassOfCategories(ci, &last, 1, (CATID *)&CAT, 0, NULL) == S_FALSE);
    IEnumCATEGORYINFO *ec = NULL; IEnumGUID *eg = NULL;
    swprintf(b, 400, L"Software\\Classes\\Component Categories\\%ls", x); put_text(LM, b, L"409", L"W1440");
    /* Win11 26100, sweep156 enum.ICatInformation_EnumCategories.{normal,identification_level,anonymous} */
    for (int who = NORMAL; who <= IDENTIFICATION; who++) {
        CATEGORYINFO one; ULONG got = 0;
        if (who == RESTRICTED) continue;
        ec = NULL; become(who); HRESULT hr = ICatInformation_EnumCategories(ci, 0x409, &ec), next = ec ? IEnumCATEGORYINFO_Next(ec, 1, &one, &got) : E_FAIL; RevertToSelf();
        if (hr != S_OK || next != (who == NORMAL ? S_OK : S_FALSE)) { printf("FAIL enum.ICatInformation_EnumCategories (token %d): %#lx, Next %#lx\n", who, hr, next); fails++; }
        if (ec) IEnumCATEGORYINFO_Release(ec);
    }
    *wcsrchr(b, '\\') = 0;
    CHECK(!set_access(LM, b, DENIED));
    CHECK(ICatInformation_EnumCategories(ci, 0x409, &ec) == S_OK && ec);
    CHECK(!set_access(LM, b, ALLOWED));
    if (ec) IEnumCATEGORYINFO_Release(ec);
    CHECK(!set_access(CU, L"Software\\Classes\\CLSID\\{FFFF0000-0000-0000-0000-000000000000}\\Implemented Categories", DENIED));
    CHECK(ICatInformation_EnumImplCategoriesOfClass(ci, &last, &eg) == S_OK && eg);
    CHECK(!set_access(CU, L"Software\\Classes\\CLSID\\{FFFF0000-0000-0000-0000-000000000000}\\Implemented Categories", ALLOWED));
    if (eg) IEnumGUID_Release(eg);
    ICatInformation_Release(ci);

    StringFromGUID2(&LIB, x, 40);
    swprintf(b, 400, L"Software\\Classes\\TypeLib\\%ls", x);
    make_keys(CU, b, L"1.%d", 60);
    wcscat(b, L"\\1.ff\\0\\win"); wcscat(b, sizeof(void *) == 8 ? L"64" : L"32");
    put_text(CU, b, NULL, L"C:\\last.tlb");
    swprintf(b, 400, L"Software\\Classes\\TypeLib\\%ls", x);
    storm(CU, b, L"0.%d");
    RUNS_N("QueryPathOfRegTypeLib", 4000) s = NULL; bad = QueryPathOfRegTypeLib(&LIB, 1, 0xff, 0, &s) != S_OK || !s; SysFreeString(s); END
    wcscat(b, L"\\1."); for (int i = 0; i < 80; i++) wcscat(b, L"0");
    RegCloseKey(make(CU, b));   /* a longer name than the old buffer had room for ended the list */
    s = NULL; CHECK(QueryPathOfRegTypeLib(&LIB, 1, 0xff, 0, &s) == S_OK && s); SysFreeString(s);
}

/* ---- WMI: StdRegProv */
static HKEY wmi_root = CU;
static HRESULT reg_method(IWbemServices *svc, const WCHAR *method, const WCHAR *key, VARIANT *names, DWORD *rc)
{
    BSTR cls = SysAllocString(L"StdRegProv"), m = SysAllocString(method); VARIANT v;
    IWbemClassObject *c = NULL, *in = NULL, *args = NULL, *res = NULL;
    HRESULT hr = IWbemServices_GetObject(svc, cls, 0, NULL, &c, NULL);
    VariantInit(names); *rc = 0xDEAD;
    if (!hr) hr = IWbemClassObject_GetMethod(c, method, 0, &in, NULL);
    if (!hr) hr = IWbemClassObject_SpawnInstance(in, 0, &args);
    if (!hr) {
        V_VT(&v) = VT_I4; V_I4(&v) = (LONG)(ULONG_PTR)wmi_root; IWbemClassObject_Put(args, L"hDefKey", 0, &v, 0);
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
    /* all of them, however many (it stopped after 4096); the performance keys' two values */
    make_keys(CU, BASE L"\\many", L"k%04d", 4200);
    CHECK(reg_method(svc, L"EnumKey", BASE L"\\many", &v, &rc) == S_OK && !rc); see_names(&v); CHECK(!missing(4200) && !twice(4200));
    wmi_root = LM;
    CHECK(reg_method(svc, L"EnumValues", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009", &v, &rc) == S_OK && !rc);
    LONG hi = -1; if (V_VT(&v) == (VT_ARRAY | VT_BSTR)) SafeArrayGetUBound(V_ARRAY(&v), 1, &hi);
    CHECK(hi == 1); VariantClear(&v);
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
    RUNS_N("the event log of a name", 4000) h = OpenEventLogW(NULL, L"ZLog1440"); bad = !GetNumberOfEventLogRecords(h, &n) || n != 7; CloseEventLog(h); END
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
    BSTR big = SysAllocString(L"w1440big"); if (INetFwRules_Item(r, big, &one)) return 3; else INetFwRule_Release(one); SysFreeString(big);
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
    static WCHAR big[600100] = L"v2.30|Action=Allow|Active=TRUE|Dir=In|Name=w1440big|Desc=";   /* a text of over 1 MiB */
    for (int i = (int)wcslen(big); i < 600000; i++) big[i] = 'd';
    big[600000] = '|'; put_text(LM, RULES, L"big", big);
    GetModuleFileNameW(NULL, self, MAX_PATH); swprintf(line, MAX_PATH + 20, L"\"%ls\" firewall", self);
    storm_values(LM, RULES, L"r%03d", 0, 600);
    { DWORD c = end(start(line)); if (c) printf("firewall process: %lu\n", c); CHECK(c == 0); }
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
static const DWORD ODD[] = { 1, 5, 4097 };
static int env_storm(const char *dir)
{
    char f[MAX_PATH]; WCHAR b[40], self[MAX_PATH], line[MAX_PATH + 20]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    for (int i = 0; i < 600; i++) { swprintf(b, 40, L"TT1440_%03d", i); put_text(CU, L"Environment", b, L"value"); }
    static BYTE odd[4097]; HKEY k = make(CU, L"Environment");   /* texts of an odd number of bytes: of the whole characters */
    for (int i = 0; i < 4097; i++) odd[i] = i % 2 ? 0 : 'o';
    for (int i = 0; i < 3; i++) { swprintf(b, 40, L"TT1440_ODD%d", ODD[i]); RegSetValueExW(k, b, 0, REG_SZ, odd, ODD[i]); }
    RegCloseKey(k);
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
    for (int i = 0; i < 3; i++) {
        char b[40]; static char v[5000]; snprintf(b, 40, "TT1440_ODD%lu", ODD[i]); memset(v, 0, sizeof v);
        DWORD n = GetEnvironmentVariableA(b, v, sizeof v);
        if (n != ODD[i] / 2 || strspn(v, "o") != n) { printf("FAIL environment: a text of %lu bytes gives %lu characters: %.20s\n", ODD[i], n, v); return 1; }
    }
    puts("ENVIRONMENT OK");
    return 0;
}

int main(int argc, char **argv)
{
    need_own_prefix();
    static const struct { const char *name; void (*run)(void); } places[] = { { "zonemap", zonemap }, { "treeset", treeset }, { "regexe", regexe }, { "counted", counted }, { "counted_rest", counted_rest }, { "cycles", cycle_rows }, { "resize", resize_rows }, { "msi", msi }, { "crypt", crypt },
        { "media", media }, { "com", com }, { "wmi", wmi }, { "eventlog", eventlog }, { "rights", rights }, { "firewall", firewall }, { "packages", packages } };
    WCHAR self[MAX_PATH], line[MAX_PATH + 20]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "churn")) { map_order(); return churn(NULL); }
    if (argc > 1 && !strcmp(argv[1], "firewall")) return firewall_process();
    if (argc > 1 && !strncmp(argv[1], "unsaved", 7)) return unsaved(argv[1]);
    if (argc > 1 && !strcmp(argv[1], "unread")) return unread();
    if (argc > 2 && !strcmp(argv[1], "heldlock")) return held_lock(argv[2], argc > 3);
    if (argc > 1 && !strcmp(argv[1], "newvalue")) return RegSetKeyValueW(LM, L"Software\\W1440held", L"v", REG_SZ, L"new", 8);
    if (argc > 1 && !strcmp(argv[1], "unread-user")) return unread_user();
    if (argc > 1 && !strcmp(argv[1], "oddlink")) return odd_link();
    if (argc > 4 && !strcmp(argv[1], "lendtoken")) return (int)lend_token(strtoul(argv[2], NULL, 0), strtoul(argv[3], NULL, 0), strtoul(argv[4], NULL, 0));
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
