/*
 * sweep156_oracle.c - suite "q1440lst": registry tools and lists (question 149, 146, 148, 144).
 *   tool     reg.exe over a key with one subkey that nobody may open, over HKLM\SAM and HKLM\SECURITY
 *   zone     MapUrlToZone when the zone map cannot be read
 *   tree     TreeSetNamedSecurityInfoW, TreeResetNamedSecurityInfoW with subkeys that cannot be listed or vanish
 *   enum     CertEnumSystemStore, ICatInformation::EnumCategories without access
 *   runs     IRegisteredTask::GetRunTimes with bad dates; PowerDuplicateScheme
 *   modules  Toolhelp, psapi and dbghelp on a process whose module list is broken
 *   tcp      GetExtendedTcpTable: a connection that is not accepted yet, a storm of connections
 *   dll      a ucrtbase.dll beside the program
 * Frame and output: see q1440.h.
 */
#include <winsock2.h>
#include "q1440.h"
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <urlmon.h>
#include <sddl.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <comcat.h>
#include <taskschd.h>
#include <powrprof.h>
#include <psapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "psapi.lib")
#endif
static WCHAR g_self[MAX_PATH];
static const GUID k_sched = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID k_isvc = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

/* how: 1 nobody may read, 2 nobody may change values, 0 everybody may do everything */
static DWORD acl(const WCHAR *key, int how)
{
    PSECURITY_DESCRIPTOR sd = NULL; HKEY k;
    DWORD e = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k);
    if (e) return e;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(how == 1 ? L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)" : how == 2 ? L"D:P(D;;0x06;;;WD)(A;;KA;;;WD)" : L"D:(A;;KA;;;WD)", 1, &sd, NULL);
    e = (DWORD)RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); RegCloseKey(k);
    return e;
}
static void mk(const WCHAR *key, int values)
{
    HKEY k; int i; WCHAR n[8];
    RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL);
    for (i = 0; i < values; i++) { _snwprintf(n, 8, L"v%d", i); RegSetValueExW(k, n, 0, REG_SZ, (const BYTE *)L"x", 4); }
    RegCloseKey(k);
}
static int have(const WCHAR *key) { HKEY k; DWORD e = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL, &k); if (!e) RegCloseKey(k); return !e; }
static DWORD values(const WCHAR *key) { HKEY k; DWORD n = 99; if (!RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, KEY_READ, &k)) { RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL); RegCloseKey(k); } return n; }
static int has(const char *a, DWORD n, const char *w)
{
    DWORD i, l = (DWORD)strlen(w);
    for (i = 0; i + l <= n; i++) if (!memcmp(a + i, w, l)) return 1;
    return 0;
}
/* a console tool: exit code; output (UTF-16 or not) as one short text */
static DWORD tool(const WCHAR *cmd, char *o, DWORD n, DWORD ms)
{
    STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    WCHAR f[MAX_PATH], c[1200];
    DWORD x = 9999, k = 0, i, m = 0;
    HANDLE h = CreateFileW(path_in(f, L"out.txt"), GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h;
    _snwprintf(c, 1200, L"%ls", cmd);
    if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, ms)) { TerminateProcess(pi.hProcess, 9998); WaitForSingleObject(pi.hProcess, 3000); }
        GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, o, n - 1, &k, NULL); CloseHandle(h); DeleteFileW(f);
    for (i = 0; i < k; i++) if (o[i] && o[i] != '\r') { char q = o[i] == '\n' || o[i] == '\t' ? '|' : o[i]; if (q != '|' || !m || o[m - 1] != '|') o[m++] = q; }
    o[m] = 0;
    return x;
}
/* reads a file, drops the zeros of UTF-16 */
static DWORD slurp(const WCHAR *f, char *b, DWORD n)
{
    DWORD k = 0, i, m = 0; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, b, n, &k, NULL); CloseHandle(h);
    for (i = 0; i < k; i++) if (b[i]) b[m++] = b[i];
    return m;
}
#define T L"Software\\q1440t"
static char g_out[4000], g_file[200000];
static void grp_tool(int arg)
{
    static const char *const n[] = { "export", "query_s", "copy_s", "delete_va.with_a_denied_subkey", "delete_va.on_the_denied_key", "delete_f.with_a_denied_subkey", "query.the_denied_key", "export.the_denied_key" };
    static const char *const m[] = { "export.HKLM_SECURITY", "query_s.HKLM_SECURITY", "export.HKLM_SAM", "query_s.HKLM_SAM", "query.HKLM_SECURITY" };
    static const WCHAR *const mc[] = { L"reg.exe export HKLM\\SECURITY \"%ls\" /y", L"reg.exe query HKLM\\SECURITY /s", L"reg.exe export HKLM\\SAM \"%ls\" /y", L"reg.exe query HKLM\\SAM /s", L"reg.exe query HKLM\\SECURITY" };
    WCHAR f[MAX_PATH], c[800]; DWORD x, k; int i;
    (void)arg;
    path_in(f, L"e.reg");
    for (i = 0; i < 8; i++) {
        static const WCHAR *const cm[] = { L"reg.exe export HKCU\\" T L" \"%ls\" /y", L"reg.exe query HKCU\\" T L" /s", L"reg.exe copy HKCU\\" T L" HKCU\\" T L"2 /s /f", L"reg.exe delete HKCU\\" T L" /va /f", L"reg.exe delete HKCU\\" T L"\\k1 /va /f", L"reg.exe delete HKCU\\" T L" /f", L"reg.exe query HKCU\\" T L"\\k1", L"reg.exe export HKCU\\" T L"\\k1 \"%ls\" /y" };
        if (!CASE("one_denied_subkey.%s", n[i])) continue;
        mk(T, 2); mk(T L"\\k0\\in", 1); mk(T L"\\k0", 1); mk(T L"\\k1\\in", 1); mk(T L"\\k1", 1); mk(T L"\\k2\\in", 1); mk(T L"\\k2", 1);
        acl(T L"\\k1", 1); DeleteFileW(f); memset(g_file, 0, sizeof g_file);
        _snwprintf(c, 800, cm[i], f); x = tool(c, g_out, 1500, 8000);
        k = slurp(f, g_file, sizeof g_file);
        CALL(x); g_err = SEED;
        ROW("(exit code) output=[%s] file_bytes=%lu file_has k0=%d k1=%d k2=%d; copy_has k0=%d k1=%d k2=%d values=%lu; source_has k0=%d k1=%d k2=%d values=%lu", g_out, k,
            has(g_file, k, "\\k0]"), has(g_file, k, "\\k1]"), has(g_file, k, "\\k2]"), have(T L"2\\k0"), have(T L"2\\k1"), have(T L"2\\k2"), have(T L"2") ? values(T L"2") : 0, have(T L"\\k0"), have(T L"\\k1"), have(T L"\\k2"), values(T));
        acl(T L"\\k1", 0); acl(T L"2\\k1", 0); RegDeleteTreeW(HKEY_CURRENT_USER, T); RegDeleteTreeW(HKEY_CURRENT_USER, T L"2");
    }
    for (i = 0; i < 5; i++) {
        if (!CASE("%s", m[i])) continue;
        DeleteFileW(f); _snwprintf(c, 800, mc[i], f); x = tool(c, g_out, 700, 8000); k = slurp(f, g_file, sizeof g_file);
        CALL(x); g_err = SEED;
        ROW("(exit code) output=[%s] file=%s", g_out, k ? "there" : "none"); DeleteFileW(f);
    }
}

/* ==== zone ==== */
#define ZM L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap"
#define ZD ZM L"\\Domains\\zone1440b.example"
static void grp_zone(int arg)
{
    static const char *const n[] = { "normal", "domain_key_denied", "Domains_denied", "ZoneMap_denied", "anonymous", "restricted_token", "identification_level", "Zones_denied" };
    static const char *const u[] = { "http://zone1440b.example/", "http://other1440.example/", "http://localhost/", "file:///C:/x.htm" };
    int i, j;
    (void)arg;
    for (i = 0; i < 8; i++) {
        const WCHAR *key = i == 1 ? ZD : i == 2 ? ZM L"\\Domains" : i == 3 ? ZM : i == 7 ? L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones" : NULL;
        IInternetSecurityManager *m = NULL; HKEY k; DWORD two = 2, d = 0, z[4], n0 = 0; HRESULT h[4], hc; BOOL im = 1; char o[300] = ""; BYTE old[2000]; DWORD ol = sizeof old; HANDLE t, r;
        if (!CASE("MapUrlToZone.%s", n[i])) continue;
        RegCreateKeyExW(HKEY_CURRENT_USER, ZD, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL); RegSetValueExW(k, L"http", 0, REG_DWORD, (BYTE *)&two, 4); RegCloseKey(k);
        k = NULL;
        if (key) { d = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k); if (!d) { RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old, &ol); d = acl(key, 1); } }
        CoInitialize(NULL);
        if (i == 4) im = ImpersonateAnonymousToken(GetCurrentThread());
        if (i == 5) { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); im = CreateRestrictedToken(t, WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &r) && ImpersonateLoggedOnUser(r); }
        if (i == 6) im = ImpersonateSelf(SecurityIdentification);
        hc = CoInternetCreateSecurityManager(NULL, &m, 0);
        for (j = 0; j < 4; j++) { WCHAR w[60]; z[j] = 0x1440; h[j] = 1; MultiByteToWideChar(CP_ACP, 0, u[j], -1, w, 60); if (m) h[j] = m->lpVtbl->MapUrlToZone(m, w, &z[j], 0); n0 += (DWORD)sprintf(o + n0, " %s=%08lX/%lX", u[j], h[j], z[j]); }
        RevertToSelf();
        if (k) { if (!d) RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old); RegCloseKey(k); }
        RegDeleteTreeW(HKEY_CURRENT_USER, ZD);
        g_ret = hc; g_exc = 0; ROWST("(create) impersonation=%d deny=%lu; result/zone (1440: not written):%s", im, d, o);
        NEXT_PROCESS();
    }
}

/* ==== tree ==== */
static char g_prog[900]; static int g_kill;
#ifdef _MSC_VER
#define PROG WINAPI     /* the SDK's FN_PROGRESS; mingw leaves the convention out */
#else
#define PROG
#endif
static void PROG prog(LPWSTR name, DWORD st, PPROG_INVOKE_SETTING inv, PVOID arg, BOOL set)
{
    const WCHAR *l = wcsstr(name, L"q1440t"); (void)arg;
    if (strlen(g_prog) < 800) sprintf(g_prog + strlen(g_prog), " %ls=%lu/%d/%d", l ? l : L"?", st, set, *inv);
    if (g_kill && l && !wcscmp(l, L"q1440t")) { g_kill = 0; RegDeleteTreeW(HKEY_CURRENT_USER, T L"\\k1"); }
}
static void grp_tree(int arg)
{
    static const char *const wn[] = { "normal", "one_subkey_denied", "a_subkey_vanishes", "root_denied", "missing" };
    int f, w, r;
    (void)arg;
    for (f = 0; f < 2; f++) for (r = 0; r < 2; r++) for (w = 0; w < 5; w++) {
        PSECURITY_DESCRIPTOR sd = NULL; PACL d = NULL; BOOL a, b; WCHAR p[200]; int hit[3], i; static const WCHAR *const kk[] = { T L"\\k0", T L"\\k1", T L"\\k2" };
        if (!CASE("%s.%s.%s", f ? "TreeResetNamedSecurityInfoW" : "TreeSetNamedSecurityInfoW", r ? "ProgressInvokeEveryObject" : "ProgressInvokeOnError", wn[w])) continue;
        mk(T, 1); mk(T L"\\k0\\in", 1); mk(T L"\\k1\\in", 1); mk(T L"\\k2\\in", 1);
        if (w == 1) acl(T L"\\k1", 1);
        if (w == 3) acl(T, 1);
        _snwprintf(p, 200, L"CURRENT_USER\\%ls", w == 4 ? L"Software\\q1440t_none" : T);
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;CI;KA;;;WD)(A;CI;KR;;;AN)", 1, &sd, NULL); GetSecurityDescriptorDacl(sd, &a, &d, &b);
        g_prog[0] = 0; g_kill = w == 2;
        if (f) CALL(TreeResetNamedSecurityInfoW(p, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, d, NULL, FALSE, prog, r ? ProgressInvokeEveryObject : ProgressInvokeOnError, NULL));
        else CALL(TreeSetNamedSecurityInfoW(p, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, d, NULL, TREE_SEC_INFO_SET, prog, r ? ProgressInvokeEveryObject : ProgressInvokeOnError, NULL));
        LocalFree(sd);
        for (i = 0; i < 3; i++) {   /* did the entry for anonymous arrive? */
            HKEY k; static BYTE s[3000]; DWORD n = sizeof s; char *t = NULL;
            hit[i] = -1;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, kk[i], 0, READ_CONTROL, &k)) continue;
            if (!RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, s, &n) && ConvertSecurityDescriptorToStringSecurityDescriptorA(s, 1, DACL_SECURITY_INFORMATION, &t, NULL)) hit[i] = strstr(t, ";;;AN)") != NULL;
            LocalFree(t); RegCloseKey(k);
        }
        ROW("new_entry_in k0=%d k1=%d k2=%d (-1: no such key); progress name=status/set/setting:%s", hit[0], hit[1], hit[2], g_prog);
        acl(T, 0); acl(T L"\\k1", 0); acl(T L"\\k1\\in", 0); RegDeleteTreeW(HKEY_CURRENT_USER, T);
    }
}

/* ==== enum ==== */
static BOOL WINAPI store_cb(const void *s, DWORD f, PCERT_SYSTEM_STORE_INFO i, void *r, void *a) { (void)s; (void)f; (void)i; (void)r; ++*(int *)a; return TRUE; }
static void grp_enum(int arg)
{
#define SC L"Software\\Microsoft\\SystemCertificates"
    static const char *const n[] = { "normal", "key_denied", "identification_level", "anonymous" };
    int i, w;
    (void)arg;
    for (i = 0; i < 4; i++) for (w = 0; w < 2; w++) {
        HKEY k = NULL; BYTE old[2000]; DWORD ol = sizeof old, d = 0; int c = 0;
        if (w && i == 1) continue;
        if (!CASE("CertEnumSystemStore.%s.%s", w ? "LocalMachine" : "CurrentUser", n[i])) continue;
        if (i == 1) { d = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, SC, 0, READ_CONTROL | WRITE_DAC, &k); RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old, &ol); d = acl(SC, 1); }
        if (i == 2) ImpersonateSelf(SecurityIdentification);
        if (i == 3) ImpersonateAnonymousToken(GetCurrentThread());
        CALL(CertEnumSystemStore(w ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER, NULL, &c, store_cb));
        RevertToSelf();
        if (k) { RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old); RegCloseKey(k); }
        ROW("deny=%lu some_stores=%d", d, c > 0);
        NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) {
        ICatInformation *ci = NULL; IEnumCATEGORYINFO *e = NULL; CATEGORYINFO x; ULONG g = 0, all = 0; HRESULT h;
        if (i == 1 || !CASE("ICatInformation_EnumCategories.%s", n[i])) continue;
        CoInitialize(NULL);
        h = CoCreateInstance(&CLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ICatInformation, (void **)&ci);
        if (h || !ci) { SKIPROW("no_manager"); continue; }
        if (i == 2) ImpersonateSelf(SecurityIdentification);
        if (i == 3) ImpersonateAnonymousToken(GetCurrentThread());
        CALL(ci->lpVtbl->EnumCategories(ci, 0x409, &e)); h = 0x7FFFFFFF;
        if (e) while ((h = e->lpVtbl->Next(e, 1, &x, &g)) == S_OK && g) all++;
        RevertToSelf();
        ROWST("enumerator=%d some_categories=%d last_Next=%08lX", e != NULL, all > 0, h);
        NEXT_PROCESS();
    }
}

/* ==== runs ==== */
static void grp_runs(int arg)
{
    static const struct { const char *n; SYSTEMTIME s, e; int no_end; DWORD cnt; int null_start; } c[] = {
        { "normal", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0 }, { "start_is_a_run", { 2030, 3, 0, 1, 12, 0, 0, 0 }, { 2030, 3, 0, 3, 11, 0, 0, 0 }, 0, 0, 0 },
        { "start_1_s_after_a_run", { 2030, 3, 0, 1, 12, 0, 1, 0 }, { 2030, 3, 0, 3, 11, 0, 0, 0 }, 0, 0, 0 }, { "end_is_a_run", { 2030, 3, 0, 1, 13, 0, 0, 0 }, { 2030, 3, 0, 3, 12, 0, 0, 0 }, 0, 0, 0 },
        { "start_month_13", { 2030, 13, 0, 1, 0, 0, 0, 0 }, { 2031, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0 }, { "start_30_February", { 2030, 2, 0, 30, 0, 0, 0, 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0 },
        { "start_24:00", { 2030, 3, 0, 1, 24, 0, 0, 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0 }, { "end_month_13", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 2030, 13, 0, 3, 23, 0, 0, 0 }, 0, 0, 0 },
        { "end_30_February", { 2030, 2, 0, 27, 0, 0, 0, 0 }, { 2030, 2, 0, 30, 0, 0, 0, 0 }, 0, 0, 0 }, { "end_before_start", { 2030, 3, 0, 3, 0, 0, 0, 0 }, { 2030, 3, 0, 1, 0, 0, 0, 0 }, 0, 0, 0 },
        { "no_end.count_0", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 0 }, 1, 0, 0 }, { "no_end.count_3", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 0 }, 1, 3, 0 }, { "end.count_1", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 1, 0 },
        { "end.count_0.10_years", { 2030, 3, 0, 1, 0, 0, 0, 0 }, { 2040, 3, 0, 1, 0, 0, 0, 0 }, 0, 0, 0 }, { "null_start", { 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 3, 1 }, { "zero_start", { 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 3, 0 }, { "weekday_wrong", { 2030, 3, 6, 1, 0, 0, 0, 0 }, { 2030, 3, 6, 3, 23, 0, 0, 0 }, 0, 0, 0 } };
    WCHAR tn[60], cm[300]; int i, j;
    ITaskService *sv = NULL; ITaskFolder *fo = NULL; IRegisteredTask *rt = NULL; HRESULT h; VARIANT v; BSTR s;
    (void)arg;
    _snwprintf(tn, 60, L"q1440run_%lu", GetCurrentProcessId());
    _snwprintf(cm, 300, L"schtasks.exe /create /f /tn %ls /sc daily /st 12:00 /sd 01/01/2026 /tr cmd.exe", tn); tool(cm, g_out, 300, 9000);
    CoInitialize(NULL); VariantInit(&v);
    h = CoCreateInstance(&k_sched, NULL, CLSCTX_INPROC_SERVER, &k_isvc, (void **)&sv);
    if (!h) h = ITaskService_Connect(sv, v, v, v, v);
    s = SysAllocString(L"\\"); if (!h) h = ITaskService_GetFolder(sv, s, &fo); SysFreeString(s);
    s = SysAllocString(tn); if (!h) h = ITaskFolder_GetTask(fo, s, &rt); SysFreeString(s);
    INFO("task", "%08lX %s", h, g_out);
    for (i = 0; i < 17; i++) {
        SYSTEMTIME *t = NULL, a = c[i].s, b = c[i].e; DWORD n = c[i].cnt; char o[300] = "";
        if (!CASE("GetRunTimes.%s", c[i].n)) continue;
        if (h) { SKIPROW("no_task"); continue; }
        CALL(IRegisteredTask_GetRunTimes(rt, c[i].null_start ? NULL : &a, c[i].no_end ? NULL : &b, &n, &t));
        if (!g_exc && SUCCEEDED((HRESULT)g_ret) && t) for (j = 0; j < (int)n && j < 5; j++) sprintf(o + strlen(o), " %04d-%02d-%02dT%02d:%02d", t[j].wYear, t[j].wMonth, t[j].wDay, t[j].wHour, t[j].wMinute);
        ROWST("count=%lu times=%d%s", n, t != NULL, i == 14 || i == 15 ? "" : o);
    }
    _snwprintf(cm, 300, L"schtasks.exe /delete /f /tn %ls", tn); tool(cm, g_out, 300, 9000);
    {
        static const GUID none = { 0x14401440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }, bal = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
        GUID mine = { 0x14401441, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }, un = none, bl = bal; GUID *d;
        static const char *const pn[] = { "unknown_source.new_guid", "unknown_source.own_guid", "good.new_guid", "good.own_guid", "good.own_guid_exists", "good.destination_is_the_source", "good.null_destination", "null_source" };
        for (i = 0; i < 8; i++) {
            GUID q = mine;
            if (!CASE("PowerDuplicateScheme.%s", pn[i])) continue;
            if (i == 4) { d = &q; PowerDuplicateScheme(NULL, &bl, &d); }
            q = i == 5 ? bal : mine; d = i == 0 || i == 2 ? NULL : &q;
            CALL(PowerDuplicateScheme(NULL, i < 2 ? &un : i == 7 ? NULL : &bl, i == 6 ? NULL : &d));
            ROW("destination=%s", !d ? "null" : d == &q ? "own" : "allocated");
            if (i != 5) PowerDeleteScheme(NULL, &mine); if (d && d != &q) { PowerDeleteScheme(NULL, d); LocalFree(d); }
        }
    }
}

/* ==== modules ==== */
static void grp_modules(int arg)
{
    static const char *const n[] = { "normal", "second_entry_points_to_nothing", "list_head_points_to_nothing", "loop_without_the_head", "Ldr_null", "Ldr_bad", "suspended_before_the_start" };
    PF(NTS, (NTAPI *qip))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess");
    PF(BOOL, (WINAPI *elm))(HANDLE, BOOL (CALLBACK *)(PCSTR, DWORD64, ULONG, PVOID), PVOID) = GET(LoadLibraryW(L"dbghelp.dll"), "EnumerateLoadedModules64");
    int i, j;
    (void)arg; (void)elm;
    for (i = 0; i < 7; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[MAX_PATH + 20], nm[100] = L""; struct { void *r0, *peb, *r1[2]; ULONG_PTR id, r2; } bi; BYTE *ldr = NULL, *head, *first = NULL, *bad = (BYTE *)(ULONG_PTR)0x10; SIZE_T w; HANDLE s; HMODULE m[200]; MODULEENTRY32W me; DWORD got = 0, e1 = 0, e2 = 0, e3 = 0, tries = 0, t0; int cnt = 0, r2, r3; DWORD last = 0;
        if (!CASE("%s", n[i])) continue;
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, MAX_PATH + 20, L"\"%ls\" stay", g_self);
        if (!CreateProcessW(g_self, c, NULL, NULL, FALSE, CREATE_NO_WINDOW | (i == 6 ? CREATE_SUSPENDED : 0), NULL, NULL, &si, &pi)) { SKIPROW("no_child"); continue; }
        if (i < 6) Sleep(500);
        qip(pi.hProcess, 0, &bi, sizeof bi, NULL);
        ReadProcessMemory(pi.hProcess, (BYTE *)bi.peb + 3 * sizeof(void *), &ldr, sizeof ldr, &w);
        head = ldr + (sizeof(void *) == 8 ? 0x10 : 0x0C);
        if (ldr) ReadProcessMemory(pi.hProcess, head, &first, sizeof first, &w);
        if (i == 1) WriteProcessMemory(pi.hProcess, first, &bad, sizeof bad, &w);
        if (i == 2) WriteProcessMemory(pi.hProcess, head, &bad, sizeof bad, &w);
        if (i == 3) WriteProcessMemory(pi.hProcess, first, &first, sizeof first, &w);
        if (i == 4 || i == 5) { if (i == 4) bad = NULL; WriteProcessMemory(pi.hProcess, (BYTE *)bi.peb + 3 * sizeof(void *), &bad, sizeof bad, &w); }
        t0 = GetTickCount();
        do { SetLastError(0); s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pi.dwProcessId); e1 = GetLastError(); tries++; if (s == INVALID_HANDLE_VALUE) Sleep(20); } while (s == INVALID_HANDLE_VALUE && tries < 20 && GetTickCount() - t0 < 4000);
        me.dwSize = sizeof me;
        if (s != INVALID_HANDLE_VALUE) { SetLastError(0); if (Module32FirstW(s, &me)) do cnt++; while (cnt < 5000 && Module32NextW(s, &me)); last = GetLastError(); CloseHandle(s); }
        SetLastError(0); r2 = K32EnumProcessModules(pi.hProcess, m, sizeof m, &got); e2 = GetLastError();
        SetLastError(0); r3 = (int)K32GetModuleBaseNameW(pi.hProcess, NULL, nm, 100); e3 = GetLastError();
        CALL(s != INVALID_HANDLE_VALUE); g_err = SEED;
        j = (int)(got / sizeof(HMODULE));
        ROW("(snapshot made) error=%lu tries=%s modules=%s walk_end=%lu; EnumProcessModules=%d/%lu modules=%s; GetModuleBaseNameW(null)=%d/%lu", e1, tries == 1 ? "1" : tries == 20 ? "20" : "some", cnt == 0 ? "0" : cnt == 1 ? "1" : cnt == 5000 ? "endless" : "several", last, r2, e2, j == 0 ? "0" : j == 1 ? "1" : j > 200 ? "more_than_200" : "several", r3 > 0, e3);
        TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}

/* ==== tcp ==== */
static volatile LONG g_stop;
static DWORD WINAPI storm(void *p)
{
    struct sockaddr_in a = *(struct sockaddr_in *)p;
    while (!g_stop) { SOCKET s = socket(AF_INET, SOCK_STREAM, 0); struct linger l = { 1, 0 }; setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l); connect(s, (struct sockaddr *)&a, sizeof a); closesocket(s); }
    return 0;
}
static void grp_tcp(int arg)
{
    WSADATA wd; struct sockaddr_in a, k; int al = sizeof a; SOCKET l, c, l2; static BYTE b[400000]; MIB_TCPTABLE_OWNER_PID *t = (void *)b; DWORD n, i, me = GetCurrentProcessId();
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 5); getsockname(l, (struct sockaddr *)&a, &al);
    if (CASE("GetExtendedTcpTable.connection_not_accepted")) {
        char o[300] = "";
        c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (struct sockaddr *)&a, sizeof a); al = sizeof k; getsockname(c, (struct sockaddr *)&k, &al);
        n = sizeof b; CALL(GetExtendedTcpTable(b, &n, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0));
        for (i = 0; i < t->dwNumEntries; i++) if ((WORD)t->table[i].dwLocalPort == a.sin_port || (WORD)t->table[i].dwRemotePort == a.sin_port)
            sprintf(o + strlen(o), " %s:state=%lu,owner=%s", (WORD)t->table[i].dwLocalPort != a.sin_port ? "client" : t->table[i].dwState == 2 ? "listener" : "server_side", t->table[i].dwState, t->table[i].dwOwningPid == me ? "me" : t->table[i].dwOwningPid ? "other" : "0");
        ROW("(sorted by nothing)%s", o); closesocket(c);
    }
    if (CASE("GetExtendedTcpTable.storm")) {
        HANDLE h[3]; int miss = 0, dup = 0, err = 0; DWORD t0; struct sockaddr_in a2;
        memset(&a2, 0, sizeof a2); a2.sin_family = AF_INET; a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK); l2 = socket(AF_INET, SOCK_STREAM, 0); bind(l2, (struct sockaddr *)&a2, sizeof a2); listen(l2, 5); al = sizeof a2; getsockname(l2, (struct sockaddr *)&a2, &al);
        for (i = 0; i < 3; i++) h[i] = CreateThread(NULL, 0, storm, &a2, 0, NULL);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 1500) {
            int f = 0; n = sizeof b; if (GetExtendedTcpTable(b, &n, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) { err++; continue; }
            for (i = 0; i < t->dwNumEntries; i++) f += t->table[i].dwState == 2 && (WORD)t->table[i].dwLocalPort == a.sin_port;
            miss += f == 0; dup += f > 1;
        }
        g_stop = 1; WaitForMultipleObjects(3, h, TRUE, 3000);
        CALL(1); g_err = SEED; ROW("a_listener_missing=%s twice=%s errors=%s", miss ? "seen" : "never", dup ? "seen" : "never", err ? "seen" : "never");
    }
}

/* ==== dll ==== */
static void grp_dll(int arg)
{
    static const WCHAR *const d[] = { L"ucrtbase.dll", L"msvcrt.dll", L"cabinet.dll", L"version.dll", L"kernel32.dll" }; int i;
    (void)arg;
    for (i = 0; i < 5; i++) {
        WCHAR dir[MAX_PATH], e[MAX_PATH], f[MAX_PATH], sys[MAX_PATH], c[2 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD x = 99; BOOL ok;
        if (!CASE("LoadLibraryW.copy_beside_the_program.%ls", d[i])) continue;
        path_in(dir, L"beside"); CreateDirectoryW(dir, NULL); _snwprintf(e, MAX_PATH, L"%ls\\p.exe", dir); CopyFileW(g_self, e, FALSE);
        GetSystemDirectoryW(sys, MAX_PATH); wcscat(sys, L"\\"); wcscat(sys, d[i]); _snwprintf(f, MAX_PATH, L"%ls\\%ls", dir, d[i]); ok = CopyFileW(sys, f, FALSE);
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" where %ls", e, d[i]);
        if (CreateProcessW(e, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 5000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CALL(x); g_err = SEED; ROW("(1 the system's, 2 the one beside the program) copied=%d", ok);
        DeleteFileW(f); DeleteFileW(e); RemoveDirectoryW(dir);
    }
}
static const Group groups[] = {
    { "lst_env", grp_env, 0, 0, 5000 }, { "tool", grp_tool, 0, 0, 25000 }, { "zone", grp_zone, 0, 0, 10000 }, { "tree", grp_tree, 0, 0, 10000 }, { "enum", grp_enum, 0, 0, 8000 },
    { "runs", grp_runs, 0, 0, 15000 }, { "modules", grp_modules, 0, 0, 30000 }, { "tcp", grp_tcp, 0, 0, 8000 }, { "dll", grp_dll, 0, 0, 8000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 2 && !strcmp(argv[1], "stay")) { Sleep(15000); return 0; }
    if (argc == 3 && !strcmp(argv[1], "where")) { WCHAR p[MAX_PATH]; HMODULE m = LoadLibraryA(argv[2]); if (!m) return 3; GetModuleFileNameW(m, p, MAX_PATH); return wcsstr(p, L"beside") || wcsstr(p, L"BESIDE") ? 2 : 1; }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440lst");
}
