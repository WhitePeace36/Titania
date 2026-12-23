/*
 * sweep168_oracle.c - suite "q1440p5": questions 171 to 174 and the rest of 165.
 *   regdel    reg delete, RegDeleteTreeW and others on trees with registry links, and on HKEY_CLASSES_ROOT with a class in both parts
 *   zone      MapUrlToZone's sister functions while the zone map cannot be read or written; does a running process see a change
 *   refused   write restricted tokens, CertEnumPhysicalStore, component categories, packages with refused keys
 *   runs      IRegisteredTask::GetRunTimes: no start, no triggers, disabled triggers, many runs
 *   mmio2     mmioClose inside the MMIOPROC, from another fiber or thread, after the thread's end; acm: acmDriverRemove
 *   jump      WinHttpCloseHandle after a jump out of the status callback
 *   com       storage, CoWaitForMultipleHandles, CoAllowSetForegroundWindow;  rpc2: what makes RpcMgmtSetServerStackSize fail
 * sweep169_oracle.c is the second half of the groups. Everything it writes lies in keys, files and tasks with its own names. Frame and output: see q1440.h.
 */
#define Q_NO_MAIN
#include "sweep165_oracle.c"
#include <ws2tcpip.h>
#include <urlmon.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <comcat.h>
#include <taskschd.h>
#include <winhttp.h>
/* tapi.h does not compile here with MSVC (C1017 without its own version macros): the one structure, packed as there */
#pragma pack(push, 1)
typedef struct { DWORD dwTotalSize, dwNeededSize, dwUsedSize, dwOptions; HANDLE hEvent; DWORD dwCompletionKey; } LineParams;
#pragma pack(pop)
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "msacm32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")

/* a program with its output in one line; the exit code */
static DWORD x_tool(const WCHAR *cmd, char *o, DWORD n, DWORD ms)
{
    STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR f[MAX_PATH], c[1200]; DWORD x = 9999, k = 0, i, m = 0;
    HANDLE h = CreateFileW(path_in(f, L"out.txt"), GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h; _snwprintf(c, 1200, L"%ls", cmd);
    if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { if (WaitForSingleObject(pi.hProcess, ms)) { TerminateProcess(pi.hProcess, 9998); WaitForSingleObject(pi.hProcess, 3000); } GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, o, n - 1, &k, NULL); CloseHandle(h); DeleteFileW(f);
    for (i = 0; i < k; i++) if (o[i] && o[i] != '\r') { char q = o[i] == '\n' || o[i] == '\t' ? '|' : o[i]; if (q != '|' || !m || o[m - 1] != '|') o[m++] = q; }
    o[m] = 0; return x;
}
static char x_out[60000];

/* ==== regdel ==== */
static WCHAR x_base[60];        /* HKCU\<x_base>: this case's own key */
static LONG x_acl(HKEY r, const WCHAR *key, const WCHAR *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL; HKEY k; LONG e = RegOpenKeyExW(r, key, 0, READ_CONTROL | WRITE_DAC, &k); if (e) return e;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, &sd, NULL); e = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd); LocalFree(sd); RegCloseKey(k); return e;
}
#define NOREAD_ L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)"
#define NOWRITE_ L"D:P(D;;0x06;;;WD)(A;;KA;;;WD)"
#define ALL_ L"D:(A;;KA;;;WD)"
static void x_mk(HKEY r, const WCHAR *base, const WCHAR *sub, int values)
{
    WCHAR p[200], n[8]; HKEY k; int i; _snwprintf(p, 200, L"%ls%ls", base, sub); if (RegCreateKeyExW(r, p, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL)) return;
    for (i = 0; i < values; i++) { _snwprintf(n, 8, L"v%d", i); RegSetValueExW(k, n, 0, REG_SZ, (const BYTE *)L"x", 4); }
    RegCloseKey(k);
}
static LONG x_link(const WCHAR *sub, const WCHAR *target)
{
    PF(NTS, (WINAPI *qk))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryKey"); struct { ULONG n; WCHAR s[300]; } q; WCHAR p[200], t[500]; HKEY k; ULONG n; LONG e;
    RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); memset(&q, 0, sizeof q); qk(k, 3, &q, sizeof q - 4, &n); RegCloseKey(k); q.s[q.n / 2] = 0;      /* \REGISTRY\USER\<sid>\Software */
    _snwprintf(t, 500, L"%ls%ls%ls", q.s, x_base + 8, target); _snwprintf(p, 200, L"%ls%ls", x_base, sub);
    e = RegCreateKeyExW(HKEY_CURRENT_USER, p, 0, NULL, REG_OPTION_CREATE_LINK, KEY_WRITE | KEY_CREATE_LINK, NULL, &k, NULL); if (e) return e;
    e = RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (const BYTE *)t, (DWORD)wcslen(t) * 2); RegCloseKey(k); return e;
}
/* <values>v{ name=...}; a link is shown and not entered */
static void x_dump(HKEY r, const WCHAR *p, char *o, int depth)
{
    HKEY k; DWORD i, n, v = 0, s = 0, t = 0; WCHAR nm[80]; LONG e = RegOpenKeyExW(r, p, REG_OPTION_OPEN_LINK, KEY_READ, &k); if (strlen(o) > 900) return;
    if (e) { if (e == 2) strcat(o, "GONE"); else sprintf(o + strlen(o), "error_%ld", e); return; }
    if (!RegQueryValueExW(k, L"SymbolicLinkValue", NULL, &t, NULL, NULL) && t == REG_LINK) { strcat(o, "LINK"); RegCloseKey(k); return; }
    RegQueryInfoKeyW(k, NULL, NULL, NULL, &s, NULL, NULL, &v, NULL, NULL, NULL, NULL); sprintf(o + strlen(o), "%luv{", v);
    for (i = 0; i < s; i++) { n = 80; if (RegEnumKeyExW(k, i, nm, &n, NULL, NULL, NULL, NULL)) break; sprintf(o + strlen(o), " %.30ls=", nm); if (depth < 4) x_dump(k, nm, o, depth + 1); }
    strcat(o, "}"); RegCloseKey(k);
}
static int x_count(const char *s, const char *w) { int n = 0; while ((s = strstr(s, w)) != NULL) { n++; s += strlen(w); } return n; }
static void grp_regdel(int arg)
{
    static const char *const sn[] = { "no_link", "link_to_a_key_outside", "link_to_the_tree_itself", "link_to_the_parent", "link_to_nothing", "link_two_levels_down", "the_named_key_is_a_link", "link_and_a_refused_subkey", "refused_subkey", "refused_key_outside_behind_the_link" };
    static const char *const on[] = { "reg_delete", "reg_delete_va", "RegDeleteTreeW_by_name", "RegDeleteTreeW_of_the_handle", "SHDeleteKeyW", "RegDeleteKeyW", "RegDeleteKeyExW", "reg_delete_of_the_link", "reg_delete_va_of_the_link", "RegDeleteTreeW_of_the_link", "RegDeleteKeyW_of_the_link", "reg_copy", "reg_query_s", "RegCopyTreeW" };
    int s, op, u; WCHAR c[400], p[200]; char o[1400]; HKEY k; LONG le; (void)arg;
    for (s = 0; s < 10; s++) for (op = 0; op < 14; op++) {
        if ((op >= 7 && op <= 10) && (s == 0 || s == 8 || s == 6)) continue;
        if (!CASE("%s.%s", on[op], sn[s])) continue;
        _snwprintf(x_base, 60, L"Software\\q1440rd_%lx_%d_%d", GetTickCount(), s, op); le = 0;
        x_mk(HKEY_CURRENT_USER, x_base, L"\\out", 2); x_mk(HKEY_CURRENT_USER, x_base, L"\\out\\s1\\deep", 1); x_mk(HKEY_CURRENT_USER, x_base, L"\\out\\s2", 1);
        if (s != 6) { x_mk(HKEY_CURRENT_USER, x_base, L"\\t", 1); x_mk(HKEY_CURRENT_USER, x_base, L"\\t\\a\\x", 1); x_mk(HKEY_CURRENT_USER, x_base, L"\\t\\z", 1); }
        switch (s) { case 1: case 7: case 9: le = x_link(L"\\t\\m", L"\\out"); break; case 2: le = x_link(L"\\t\\m", L"\\t"); break; case 3: le = x_link(L"\\t\\m", L""); break; case 4: le = x_link(L"\\t\\m", L"\\none"); break; case 5: le = x_link(L"\\t\\a\\m", L"\\out"); break; case 6: le = x_link(L"\\t", L"\\out"); break; }
        if (s == 7 || s == 8) { x_mk(HKEY_CURRENT_USER, x_base, L"\\t\\n\\in", 1); _snwprintf(p, 200, L"%ls\\t\\n", x_base); x_acl(HKEY_CURRENT_USER, p, NOREAD_); }
        if (s == 9) { _snwprintf(p, 200, L"%ls\\out\\s1", x_base); x_acl(HKEY_CURRENT_USER, p, NOREAD_); }
        _snwprintf(p, 200, op >= 7 && op <= 10 ? s == 5 ? L"%ls\\t\\a\\m" : L"%ls\\t\\m" : L"%ls\\t", x_base); x_out[0] = 0;
        switch (op) {
        case 0: case 7: _snwprintf(c, 400, L"reg.exe delete \"HKCU\\%ls\" /f", p); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 1: case 8: _snwprintf(c, 400, L"reg.exe delete \"HKCU\\%ls\" /va /f", p); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 2: case 9: CALL(RegDeleteTreeW(HKEY_CURRENT_USER, p)); break;
        case 3: k = NULL; RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_ALL_ACCESS, &k); CALL(RegDeleteTreeW(k, NULL)); RegCloseKey(k); break;
        case 4: CALL(SHDeleteKeyW(HKEY_CURRENT_USER, p)); break; case 5: case 10: CALL(RegDeleteKeyW(HKEY_CURRENT_USER, p)); break; case 6: CALL(RegDeleteKeyExW(HKEY_CURRENT_USER, p, 0, 0)); break;
        case 11: _snwprintf(c, 400, L"reg.exe copy \"HKCU\\%ls\" \"HKCU\\%ls\\copy\" /s /f", p, x_base); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 12: _snwprintf(c, 400, L"reg.exe query \"HKCU\\%ls\" /s", p); CALL(x_tool(c, x_out, sizeof x_out, 4000)); u = x_count(x_out, "HKEY_CURRENT_USER\\"); sprintf(x_out, u > 400 ? "more than 400 keys listed" : "%d keys listed", u); break;
        case 13: { HKEY a = NULL, b = NULL; RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_READ, &a); _snwprintf(c, 400, L"%ls\\copy", x_base); RegCreateKeyExW(HKEY_CURRENT_USER, c, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &b, NULL); CALL(s == 2 || s == 3 ? 7777 : RegCopyTreeW(a, NULL, b)); RegCloseKey(a); RegCloseKey(b); break; }      /* 7777: not called, the copy would not end */
        }
        if (x_out[0] && strstr(x_out, "q1440rd_")) strcpy(strstr(x_out, "q1440rd_"), "...");
        _snwprintf(p, 200, s == 9 ? L"%ls\\out\\s1" : L"%ls\\t\\n", x_base); x_acl(HKEY_CURRENT_USER, p, ALL_);
        o[0] = 0; x_dump(HKEY_CURRENT_USER, x_base, o, 0); ROW("link_error=%ld output=[%s] afterwards %s", le, x_out, o);
        for (u = 0; u < 3; u++) { PF(NTS, (WINAPI *dk))(HANDLE) = GET(g_nt, "NtDeleteKey"); _snwprintf(p, 200, u == 0 ? L"%ls\\t\\m" : u == 1 ? L"%ls\\t\\a\\m" : L"%ls\\t", x_base); if (u == 2 && s != 6) break; if (!RegOpenKeyExW(HKEY_CURRENT_USER, p, REG_OPTION_OPEN_LINK, DELETE | KEY_READ, &k)) { dk(k); RegCloseKey(k); } }
        SHDeleteKeyW(HKEY_CURRENT_USER, x_base);
    }
}
static void grp_hkcr(int arg)
{
    static const char *const sn[] = { "HKCU_only", "HKLM_only", "both", "both.HKCU_subkey_refused", "both.HKLM_subkey_refused" };
    static const char *const on[] = { "reg_delete", "reg_delete.both", "reg_delete.monly", "reg_delete.uonly", "reg_delete_va", "reg_delete_v_m0", "reg_delete_v_u0", "reg_delete_v_v0", "RegDeleteTreeW_by_name", "RegDeleteTreeW_of_the_handle", "SHDeleteKeyW", "RegDeleteKeyW.both", "RegDeleteKeyW.monly", "RegDeleteKeyExW.both", "RegDeleteValueW.m0", "RegDeleteValueW.v0", "reg_delete_twice", "RegDeleteTreeW_twice" };
    int s, op; WCHAR c[400], cls[60], p[120], b[120]; char o[1400]; HKEY k; (void)arg;
    for (s = 0; s < 5; s++) for (op = 0; op < 18; op++) {
        if (s > 2 && op != 0 && op != 8 && op != 9 && op != 10) continue;
        if (!CASE("%s.%s", on[op], sn[s])) continue;
        _snwprintf(cls, 60, L"zzq1440_%lx_%d_%d", GetTickCount(), s, op); _snwprintf(b, 120, L"Software\\Classes\\%ls", cls);
        if (s != 1) { x_mk(HKEY_CURRENT_USER, b, L"", 1); x_mk(HKEY_CURRENT_USER, b, L"\\both\\ub", 1); x_mk(HKEY_CURRENT_USER, b, L"\\uonly\\u", 1); if (!RegOpenKeyExW(HKEY_CURRENT_USER, b, 0, KEY_WRITE, &k)) { RegSetValueExW(k, L"u0", 0, REG_SZ, (const BYTE *)L"u", 4); RegCloseKey(k); } }
        if (s != 0) { x_mk(HKEY_LOCAL_MACHINE, b, L"", 1); x_mk(HKEY_LOCAL_MACHINE, b, L"\\both\\mb", 1); x_mk(HKEY_LOCAL_MACHINE, b, L"\\monly\\m", 1); if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, b, 0, KEY_WRITE, &k)) { RegSetValueExW(k, L"m0", 0, REG_SZ, (const BYTE *)L"m", 4); RegCloseKey(k); } }
        if (s == 3) { _snwprintf(p, 120, L"%ls\\uonly", b); x_acl(HKEY_CURRENT_USER, p, NOREAD_); }
        if (s == 4) { _snwprintf(p, 120, L"%ls\\monly", b); x_acl(HKEY_LOCAL_MACHINE, p, NOREAD_); }
        x_out[0] = 0; _snwprintf(p, 120, L"%ls%ls", cls, op == 1 || op == 11 || op == 13 ? L"\\both" : op == 2 || op == 12 ? L"\\monly" : op == 3 ? L"\\uonly" : L"");
        switch (op) {
        case 0: case 1: case 2: case 3: case 16: _snwprintf(c, 400, L"reg.exe delete \"HKCR\\%ls\" /f", p); if (op == 16) x_tool(c, x_out, 400, 4000); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 4: _snwprintf(c, 400, L"reg.exe delete \"HKCR\\%ls\" /va /f", p); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 5: case 6: case 7: _snwprintf(c, 400, L"reg.exe delete \"HKCR\\%ls\" /v %ls /f", p, op == 5 ? L"m0" : op == 6 ? L"u0" : L"v0"); CALL(x_tool(c, x_out, 400, 4000)); break;
        case 8: CALL(RegDeleteTreeW(HKEY_CLASSES_ROOT, p)); break; case 17: RegDeleteTreeW(HKEY_CLASSES_ROOT, p); CALL(RegDeleteTreeW(HKEY_CLASSES_ROOT, p)); break;
        case 9: case 14: case 15: k = NULL; RegOpenKeyExW(HKEY_CLASSES_ROOT, p, 0, KEY_ALL_ACCESS, &k); if (op == 9) CALL(RegDeleteTreeW(k, NULL)); else CALL(RegDeleteValueW(k, op == 14 ? L"m0" : L"v0")); RegCloseKey(k); break;
        case 10: CALL(SHDeleteKeyW(HKEY_CLASSES_ROOT, p)); break; case 11: case 12: CALL(RegDeleteKeyW(HKEY_CLASSES_ROOT, p)); break; case 13: CALL(RegDeleteKeyExW(HKEY_CLASSES_ROOT, p, 0, 0)); break;
        }
        if (s == 3) { _snwprintf(p, 120, L"%ls\\uonly", b); x_acl(HKEY_CURRENT_USER, p, ALL_); }
        if (s == 4) { _snwprintf(p, 120, L"%ls\\monly", b); x_acl(HKEY_LOCAL_MACHINE, p, ALL_); }
        if (strstr(x_out, "zzq1440_")) strcpy(strstr(x_out, "zzq1440_"), "...");
        strcpy(o, "HKCU="); x_dump(HKEY_CURRENT_USER, b, o, 0); strcat(o, " HKLM="); x_dump(HKEY_LOCAL_MACHINE, b, o, 0); ROW("output=[%s] afterwards %s", x_out, o);
        SHDeleteKeyW(HKEY_CURRENT_USER, b); SHDeleteKeyW(HKEY_LOCAL_MACHINE, b);
    }
}

/* ==== zone ==== */
#define ZIS L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\"
#define ZDOM ZIS L"ZoneMap\\Domains\\zone1440c.example"
static const GUID x_ex2 = { 0xF1E50292, 0xA795, 0x4117, { 0x8E, 0x09, 0x2B, 0x56, 0x0A, 0x72, 0xAC, 0x60 } };
static void x_dom(DWORD zone) { HKEY k; RegCreateKeyExW(HKEY_CURRENT_USER, ZDOM, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL); RegSetValueExW(k, L"http", 0, REG_DWORD, (BYTE *)&zone, 4); RegCloseKey(k); }
static BOOL x_low(void)
{
    HANDLE t, d; TOKEN_MANDATORY_LABEL l; PSID s = NULL; BOOL r; ConvertStringSidToSidW(L"S-1-16-4096", &s); l.Label.Sid = s; l.Label.Attributes = SE_GROUP_INTEGRITY; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t);
    r = DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &d) && SetTokenInformation(d, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(s)) && SetThreadToken(NULL, d); return r;
}
static void grp_zone(int arg)
{
    static const char *const n[] = { "normal", "domain_key_denied", "Domains_denied", "ZoneMap_denied", "anonymous", "write_restricted_token", "identification_level", "Zones_denied", "ZoneMap_write_denied", "low_integrity" };
    static const char *const fn[] = { "MapUrlToZone", "ProcessUrlAction_1400", "GetSecurityId", "MapUrlToZoneEx2", "ProcessUrlAction_1400_no_NOUI_flag" };
    static const WCHAR *const u[] = { L"http://zone1440c.example/", L"http://other1440.example/", L"http://localhost/", L"file:///C:/x.htm" }; static const char *const un[] = { "in_the_map", "not_in_the_map", "localhost", "file" };
    int i, f, j; (void)arg;
    for (f = 0; f < 4; f++) for (i = 0; i < 10; i++) {
        const WCHAR *key = i == 1 ? ZDOM : i == 2 ? ZIS L"ZoneMap\\Domains" : i == 3 || i == 8 ? ZIS L"ZoneMap" : i == 7 ? ZIS L"Zones" : NULL; IInternetSecurityManager *m = NULL; HKEY k = NULL; DWORD d = 0; HRESULT hc; BOOL im = 1; char o[900] = ""; BYTE old[2000]; DWORD ol = sizeof old; HANDLE t, r;
        if (!CASE("%s.%s", fn[f], n[i])) continue;
        x_dom(2); if (key) { d = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k); if (!d) { RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old, &ol); d = (DWORD)x_acl(HKEY_CURRENT_USER, key, i == 8 ? NOWRITE_ : NOREAD_); } }
        CoInitialize(NULL);
        if (i == 4) im = ImpersonateAnonymousToken(GetCurrentThread());
        if (i == 5) { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); im = CreateRestrictedToken(t, WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &r) && ImpersonateLoggedOnUser(r); }
        if (i == 6) im = ImpersonateSelf(SecurityIdentification);
        if (i == 9) im = x_low();
        hc = CoInternetCreateSecurityManager(NULL, &m, 0);
        for (j = 0; j < 4 && m; j++) {
            DWORD z = 0x1440, pol = 0x55555555, cb = 200, fl = 0x1440; BYTE id[200]; HRESULT h; char *w = o + strlen(o);
            if (f == 0) { h = m->lpVtbl->MapUrlToZone(m, u[j], &z, 0); sprintf(w, " %s=%08lX/%lX", un[j], h, z); }
            if (f == 1) { h = m->lpVtbl->ProcessUrlAction(m, u[j], 0x1400, (BYTE *)&pol, 4, NULL, 0, PUAF_NOUI, 0); sprintf(w, " %s=%08lX/%lX", un[j], h, pol); }
            if (f == 2) { DWORD q; memset(id, 0, sizeof id); h = m->lpVtbl->GetSecurityId(m, u[j], id, &cb, 0); memcpy(&q, id + (cb >= 4 && cb <= 200 ? cb - 4 : 0), 4); sprintf(w, " %s=%08lX/size %lu [%.60s] zone %lX", un[j], h, cb, FAILED(h) ? "" : (char *)id, FAILED(h) ? 0 : q); }
            if (f == 3) { IInternetSecurityManagerEx2 *m2 = NULL; IUri *iu = NULL; LPWSTR map = NULL; HRESULT q = m->lpVtbl->QueryInterface(m, &x_ex2, (void **)&m2); CreateUri(u[j], Uri_CREATE_CANONICALIZE, 0, &iu); if (!m2) { sprintf(w, " no_interface_%08lX", q); break; } h = m2->lpVtbl->MapUrlToZoneEx2(m2, iu, &z, 0, &map, &fl); sprintf(w, " %s=%08lX/%lX mapped=%s flags=%lX", un[j], h, z, map ? "set" : "NULL", fl); m2->lpVtbl->Release(m2); }
        }
        RevertToSelf(); if (k) { if (!d) RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old); RegCloseKey(k); }
        RegDeleteTreeW(HKEY_CURRENT_USER, ZDOM); RegDeleteKeyW(HKEY_CURRENT_USER, ZDOM);
        g_ret = hc; g_exc = 0; ROWST("(create) state=%d deny=%lu%s", im, d, o); NEXT_PROCESS();
    }
    for (i = 0; i < 5; i++) {       /* does a running process see a change of the map */
        static const char *const cn[] = { "written_by_this_process", "written_by_reg_exe", "SetZoneMapping", "value_changed_by_reg_exe", "removed_by_reg_exe" }; IInternetSecurityManager *m = NULL, *m2 = NULL; DWORD z[5] = { 99, 99, 99, 99, 99 }; HRESULT h = 1; int a;
        if (!CASE("change.%s", cn[i])) continue;
        CoInitialize(NULL); RegDeleteTreeW(HKEY_CURRENT_USER, ZDOM); RegDeleteKeyW(HKEY_CURRENT_USER, ZDOM); if (i >= 3) x_dom(2);
        CoInternetCreateSecurityManager(NULL, &m, 0); m->lpVtbl->MapUrlToZone(m, u[0], &z[0], 0);
        if (i == 0) { x_dom(2); h = 0; } if (i == 1) h = (HRESULT)x_tool(L"reg.exe add \"HKCU\\" ZDOM L"\" /v http /t REG_DWORD /d 2 /f", x_out, 300, 4000);
        if (i == 2) h = m->lpVtbl->SetZoneMapping(m, 2, L"http://zone1440c.example", SZM_CREATE); if (i == 3) h = (HRESULT)x_tool(L"reg.exe add \"HKCU\\" ZDOM L"\" /v http /t REG_DWORD /d 4 /f", x_out, 300, 4000); if (i == 4) h = (HRESULT)x_tool(L"reg.exe delete \"HKCU\\" ZDOM L"\" /f", x_out, 300, 4000);
        m->lpVtbl->MapUrlToZone(m, u[0], &z[1], 0); CoInternetCreateSecurityManager(NULL, &m2, 0); m2->lpVtbl->MapUrlToZone(m2, u[0], &z[2], 0); Sleep(1200); m->lpVtbl->MapUrlToZone(m, u[0], &z[3], 0); m2->lpVtbl->MapUrlToZone(m2, u[0], &z[4], 0);
        a = (int)h; CALL(0); ROWST("change=%08lX before=%lu at_once=%lu new_manager=%lu after_1.2_s=%lu/%lu", (ULONG)a, z[0], z[1], z[2], z[3], z[4]); RegDeleteTreeW(HKEY_CURRENT_USER, ZDOM); RegDeleteKeyW(HKEY_CURRENT_USER, ZDOM); NEXT_PROCESS();
    }
}

/* ==== refused ==== */
static int x_stores; static char x_names[300];
static BOOL WINAPI x_phys(const void *s, DWORD f, LPCWSTR nm, PCERT_PHYSICAL_STORE_INFO i, void *r, void *a) { (void)s; (void)f; (void)r; (void)a; x_stores++; if (strlen(x_names) < 230) { if ((ULONG_PTR)i->pszOpenStoreProvider < 0x10000) sprintf(x_names + strlen(x_names), " %.24ls:#%u:%lx", nm, (unsigned)(ULONG_PTR)i->pszOpenStoreProvider, i->dwFlags); else sprintf(x_names + strlen(x_names), " %.24ls:%.10s:%lx", nm, i->pszOpenStoreProvider, i->dwFlags); } return TRUE; }
static BOOL x_state(int i) { return i == 2 ? ImpersonateSelf(SecurityIdentification) : i == 3 ? ImpersonateAnonymousToken(GetCurrentThread()) : TRUE; }
static void grp_refused(int arg)
{
    static const char *const tn[] = { "not_restricted", "write_restricted.no_SID", "write_restricted.WR", "write_restricted.Everyone", "restricted.no_SID", "restricted.Everyone", "write_restricted.Everyone_and_WR" }, *const dn[] = { "Everyone", "Everyone_and_WR", "WR_only", "Administrators", "Everyone_read_WR_all" };
    static const WCHAR *const kd[] = { L"D:P(A;;KA;;;WD)", L"D:P(A;;KA;;;WD)(A;;KA;;;WR)", L"D:P(A;;KA;;;WR)", L"D:P(A;;KA;;;BA)", L"D:P(A;;KR;;;WD)(A;;KA;;;WR)" }, *const fd[] = { L"D:P(A;;FA;;;WD)", L"D:P(A;;FA;;;WD)(A;;FA;;;WR)", L"D:P(A;;FA;;;WR)", L"D:P(A;;FA;;;BA)", L"D:P(A;;FR;;;WD)(A;;FA;;;WR)" };
    static const char *const sn[] = { "normal", "key_denied", "identification_level", "anonymous" };
    int t, d, i, w; (void)arg;
    for (t = 0; t < 7; t++) for (d = 0; d < 5; d++) {
        static const DWORD ka[] = { KEY_READ, KEY_SET_VALUE, DELETE, KEY_CREATE_SUB_KEY, WRITE_DAC, MAXIMUM_ALLOWED }, fa[] = { GENERIC_READ, FILE_WRITE_DATA, DELETE, FILE_APPEND_DATA, WRITE_DAC, MAXIMUM_ALLOWED };
        HANDLE p, r = NULL, q = NULL; SID_AND_ATTRIBUTES s[2]; PSID wr = NULL, wd = NULL; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; WCHAR key[60], f[MAX_PATH]; HKEY k; char o[400] = ""; BOOL c; DWORD hr = 9, n = 0; DWORD e;
        if (!CASE("token.%s.object_%s", tn[t], dn[d])) continue;
        ConvertStringSidToSidW(L"S-1-5-33", &wr); ConvertStringSidToSidW(L"S-1-1-0", &wd); memset(s, 0, sizeof s); s[0].Sid = t == 2 ? wr : wd; s[1].Sid = wr;
        _snwprintf(key, 60, L"Software\\q1440wr_%lx_%d_%d", GetTickCount(), t, d); ConvertStringSecurityDescriptorToSecurityDescriptorW(kd[d], 1, &sa.lpSecurityDescriptor, NULL); RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_READ, &sa, &k, NULL); RegCloseKey(k);
        ConvertStringSecurityDescriptorToSecurityDescriptorW(fd[d], 1, &sa.lpSecurityDescriptor, NULL); path_in(f, L"wr.txt"); CloseHandle(CreateFileW(f, GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL));
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); c = t == 0 ? DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &r) : CreateRestrictedToken(p, t == 1 || t == 2 || t == 3 || t == 6 ? WRITE_RESTRICTED : 0, 0, NULL, 0, NULL, t == 1 || t == 4 ? 0 : t == 6 ? 2 : 1, s, &r); e = c ? 0 : GetLastError();
        if (c) { GetTokenInformation(r, TokenHasRestrictions, &hr, 4, &n); DuplicateTokenEx(r, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &q); SetThreadToken(NULL, q); }
        for (i = 0; i < 6; i++) { LONG x = RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, ka[i], &k); sprintf(o + strlen(o), " %ld", x); if (!x) RegCloseKey(k); }
        strcat(o, "; file"); for (i = 0; i < 6; i++) { HANDLE h = CreateFileW(f, fa[i], 7, NULL, OPEN_EXISTING, 0, NULL); sprintf(o + strlen(o), " %lu", h == INVALID_HANDLE_VALUE ? GetLastError() : 0); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        RevertToSelf(); CALL(IsTokenRestricted(r)); ROW("(IsTokenRestricted) CreateRestrictedToken=%lu TokenHasRestrictions=%lu; read set delete create_or_append WRITE_DAC maximum: key%s", e, hr, o); RegDeleteKeyW(HKEY_CURRENT_USER, key); DeleteFileW(f); CloseHandle(r); CloseHandle(p);
    }
    for (i = 0; i < 4; i++) for (w = 0; w < 4; w++) {
        static const WCHAR *const st[] = { L"My", L"Root", L"q1440none", L"My" }; static const char *const stn[] = { "CurrentUser_My", "CurrentUser_Root", "CurrentUser_unknown", "LocalMachine_My" }; BYTE old[2000]; DWORD ol = sizeof old; HKEY k = NULL; DWORD dn_ = 0; const WCHAR *key = w == 1 ? L"Software\\Microsoft\\SystemCertificates\\Root" : L"Software\\Microsoft\\SystemCertificates\\My";
        if (i == 1 && w >= 2) continue;
        if (!CASE("CertEnumPhysicalStore.%s.%s", stn[w], sn[i])) continue;
        if (i == 1) { dn_ = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k); if (!dn_) { RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old, &ol); dn_ = (DWORD)x_acl(HKEY_CURRENT_USER, key, NOREAD_); } }
        x_stores = 0; x_names[0] = 0; x_state(i); CALL(CertEnumPhysicalStore(st[w], w == 3 ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER, NULL, x_phys)); RevertToSelf(); if (k) { if (!dn_) RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old); RegCloseKey(k); }
        ROW("deny=%lu stores=%d%s", dn_, x_stores, x_names); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) for (w = 0; w < 3; w++) {
        static const CATID cat = { 0x40FC6ED4, 0x2438, 0x11CF, { 0xA3, 0xDB, 0x08, 0x00, 0x36, 0xF1, 0x25, 0x02 } }, nocat = { 0x14401440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }; ICatInformation *ci = NULL; IEnumCLSID *e = NULL; HRESULT h; CLSID x; ULONG g = 0, all = 0;
        if (i == 1 || !CASE("ICatInformation.%s.%s", w == 0 ? "EnumClassesOfCategories" : w == 1 ? "EnumClassesOfCategories_unknown" : "IsClassOfCategories", sn[i])) continue;
        CoInitialize(NULL); h = CoCreateInstance(&CLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ICatInformation, (void **)&ci); if (h || !ci) { SKIPROW("no_manager"); continue; }
        x_state(i); if (w == 2) CALL(ci->lpVtbl->IsClassOfCategories(ci, &nocat, 1, &cat, 0, NULL)); else CALL(ci->lpVtbl->EnumClassesOfCategories(ci, 1, w ? &nocat : &cat, 0, NULL, &e)); h = 0x7FFFFFFF; if (e) while ((h = e->lpVtbl->Next(e, 1, &x, &g)) == S_OK && g) all++;
        RevertToSelf(); ROWST("enumerator=%d some=%d last_Next=%08lX", e != NULL, all > 0, h); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) for (w = 0; w < 3; w++) {
        PF(LONG, (WINAPI *gp))(PCWSTR, UINT32 *, PWSTR *, UINT32 *, WCHAR *) = GET(g_k32, "GetPackagesByPackageFamily"); static const WCHAR *const fam[] = { L"Microsoft.SecHealthUI_8wekyb3d8bbwe", L"Q1440.None_8wekyb3d8bbwe", L"no family" }; static const char *const fnm[] = { "SecHealthUI", "unknown", "malformed" }; UINT32 c = 0, l = 0;
        if (i == 1 || !CASE("GetPackagesByPackageFamily.%s.%s", fnm[w], sn[i])) continue;
        x_state(i); CALL(gp(fam[w], &c, NULL, &l, NULL)); RevertToSelf(); ROW("count=%u length=%u", c, l); NEXT_PROCESS();
    }
}

/* ==== runs ==== */
static const GUID x_sched = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } }, x_isvc = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static void x_when(char *o, const SYSTEMTIME *t)        /* a date near today as a distance: the rows must not change from day to day */
{
    SYSTEMTIME n; FILETIME a, b; LONGLONG x, y; GetLocalTime(&n); SystemTimeToFileTime(&n, &a); SystemTimeToFileTime(t, &b); memcpy(&x, &a, 8); memcpy(&y, &b, 8); y = (y - x) / 10000000;
    if (y > -200000 && y < 200000) sprintf(o + strlen(o), " %s", y < 0 ? "just_before_now" : y <= 86400 ? "the_next_one_from_now" : "1_to_2_days_from_now"); else sprintf(o + strlen(o), " %04d-%02d-%02dT%02d:%02d", t->wYear, t->wMonth, t->wDay, t->wHour, t->wMinute);
}
#define TD(b, more) L"<CalendarTrigger><StartBoundary>" b L"</StartBoundary>" more L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"
static void grp_runs(int arg)
{
    static const struct { const char *n; const WCHAR *x; } tr[] = {
        { "daily_since_2020", TD(L"2020-01-01T12:00:00", L"") }, { "daily_from_2030", TD(L"2030-06-01T12:00:00", L"") }, { "daily_since_1950", TD(L"1950-01-01T12:00:00", L"") }, { "once_in_2020", L"<TimeTrigger><StartBoundary>2020-01-01T12:00:00</StartBoundary></TimeTrigger>" }, { "once_in_2030", L"<TimeTrigger><StartBoundary>2030-06-01T12:00:00</StartBoundary></TimeTrigger>" },
        { "disabled_daily", TD(L"2020-01-01T12:00:00", L"<Enabled>false</Enabled>") }, { "disabled_daily_and_daily_from_2030", TD(L"2020-01-01T12:00:00", L"<Enabled>false</Enabled>") TD(L"2030-06-01T12:00:00", L"") }, { "ended_daily", L"<CalendarTrigger><StartBoundary>2020-01-01T12:00:00</StartBoundary><EndBoundary>2020-01-05T00:00:00</EndBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>" },
        { "logon", L"<LogonTrigger/>" }, { "disabled_logon", L"<LogonTrigger><Enabled>false</Enabled></LogonTrigger>" }, { "boot", L"<BootTrigger/>" }, { "no_trigger", L"" }, { "logon_and_daily_from_2030", L"<LogonTrigger/>" TD(L"2030-06-01T12:00:00", L"") }, { "every_5_minutes_since_2020", L"<TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary></TimeTrigger>" }, { "registration", L"<RegistrationTrigger/>" }, { "idle", L"<IdleTrigger/>" } };
    static const struct { const char *n; SYSTEMTIME s, e; int ns, ne; DWORD c; } q[] = {
        { "start_NULL.end_NULL.count_3", { 0 }, { 0 }, 1, 1, 3 }, { "start_zero.end_NULL.count_3", { 0 }, { 0 }, 0, 1, 3 }, { "start_NULL.end_2032.count_3", { 0 }, { 2032, 1, 0, 1, 0, 0, 0, 0 }, 1, 0, 3 }, { "start_NULL.end_2021.count_3", { 0 }, { 2021, 1, 0, 1, 0, 0, 0, 0 }, 1, 0, 3 }, { "start_NULL.end_2021.count_0", { 0 }, { 2021, 1, 0, 1, 0, 0, 0, 0 }, 1, 0, 0 },
        { "start_2019.end_NULL.count_3", { 2019, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_1601.end_NULL.count_3", { 1601, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_2019.end_2045.count_0", { 2019, 1, 0, 1, 0, 0, 0, 0 }, { 2045, 1, 0, 1, 0, 0, 0, 0 }, 0, 0, 0 }, { "start_2019.end_2045.count_5000", { 2019, 1, 0, 1, 0, 0, 0, 0 }, { 2045, 1, 0, 1, 0, 0, 0, 0 }, 0, 0, 5000 }, { "start_2019.end_zero.count_3", { 2019, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 0, 3 },
        { "start_zero.end_zero.count_3", { 0 }, { 0 }, 0, 0, 3 }, { "start_month_0.end_NULL.count_3", { 2030, 0, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_day_0.end_NULL.count_3", { 2030, 1, 0, 0, 0, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_year_0.end_NULL.count_3", { 0, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_only_the_hour.end_NULL.count_3", { 0, 0, 0, 0, 5, 0, 0, 0 }, { 0 }, 0, 1, 3 }, { "start_2037.end_2039.count_0", { 2037, 9, 0, 1, 0, 0, 0, 0 }, { 2039, 1, 0, 1, 0, 0, 0, 0 }, 0, 0, 0 } };
    ITaskService *sv = NULL; ITaskFolder *fo = NULL; HRESULT h; VARIANT v; BSTR s; int i, j; (void)arg;
    CoInitialize(NULL); VariantInit(&v); h = CoCreateInstance(&x_sched, NULL, CLSCTX_INPROC_SERVER, &x_isvc, (void **)&sv); if (!h) h = ITaskService_Connect(sv, v, v, v, v); s = SysAllocString(L"\\"); if (!h) h = ITaskService_GetFolder(sv, s, &fo); SysFreeString(s);
    INFO("folder", "%08lX", h); if (h) return;
    for (i = 0; i < 16; i++) {
        IRegisteredTask *rt = NULL; int made = 0; WCHAR tn[60]; static WCHAR xml[3000]; HRESULT hr = 1; _snwprintf(tn, 60, L"q1440gr_%lx_%d", GetTickCount(), i);
        for (j = 0; j < 17; j++) {
            SYSTEMTIME *t = NULL, a, b; DWORD n; char o[200] = ""; DATE dt = -1;
            if (j < 16 ? !CASE("GetRunTimes.%s.%s", tr[i].n, q[j].n) : !CASE("NextRunTime.%s", tr[i].n)) continue;
            if (!made++) {
                BSTR x, nm = SysAllocString(tn); _snwprintf(xml, 3000, L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers>%ls</Triggers><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit</Arguments></Exec></Actions></Task>", tr[i].x);
                x = SysAllocString(xml); hr = ITaskFolder_RegisterTask(fo, nm, x, TASK_CREATE, v, v, TASK_LOGON_INTERACTIVE_TOKEN, v, &rt); SysFreeString(x); SysFreeString(nm);
            }
            if (!rt) { sprintf(o, "not_registered_%08lX", hr); SKIPROW(o); continue; }
            if (j == 16) { SYSTEMTIME st; CALL(IRegisteredTask_get_NextRunTime(rt, &dt)); if (dt > 1 && VariantTimeToSystemTime(dt, &st)) x_when(o, &st); else sprintf(o, " value %.1f", dt); ROWST("%s", o); continue; }
            a = q[j].s; b = q[j].e; n = q[j].c; CALL(IRegisteredTask_GetRunTimes(rt, q[j].ns ? NULL : &a, q[j].ne ? NULL : &b, &n, &t));
            if (!g_exc && SUCCEEDED((HRESULT)g_ret) && t && n) { x_when(o, &t[0]); if (n > 1) x_when(o, &t[1]); if (n > 2) { strcat(o, " last"); x_when(o, &t[n - 1]); } }
            ROWST("count=%lu times=%d%s", n, t != NULL, o);
        }
        if (rt) { BSTR nm = SysAllocString(tn); IRegisteredTask_Release(rt); ITaskFolder_DeleteTask(fo, nm, 0); SysFreeString(nm); }
    }
}

/* ==== mmio2 ==== */
static int c_at = -1, c_how, c_n[8]; static LONGLONG c_in; static void *c_main, *c_other; static HANDLE c_ev;
static DWORD WINAPI c_closer(void *p) { *(LONGLONG *)p = mmioClose(g_h, 0); return 0; }
static void CALLBACK c_fiber(void *p) { (void)p; c_in = mmioClose(g_h, 0); SwitchToFiber(c_main); }
static LRESULT CALLBACK cproc(LPSTR info, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *i = (MMIOINFO *)info; if (msg < 8) c_n[msg]++;
    if ((int)msg == c_at) {
        c_at = -1;
        switch (c_how) {
        case 0: c_in = mmioClose(g_h, 0); break; case 1: SwitchToFiber(c_other); break;
        case 2: { static LONGLONG r; HANDLE t; r = -55; t = CreateThread(NULL, 0, c_closer, &r, 0, NULL); c_in = WaitForSingleObject(t, 600) ? -99 : r; break; }
        case 3: ExitThread(5); case 4: SetEvent(c_ev); Sleep(30000); break; case 5: SwitchToFiber(c_main); break; case 6: c_in = mmioClose(g_h, 0); c_in = c_in * 1000 + mmioClose(g_h, 0); break;
        }
    }
    switch (msg) { case MMIOM_READ: memset((void *)a, 'r', (size_t)b); return b; case MMIOM_WRITE: return b; case MMIOM_SEEK: i->lDiskOffset = (LONG)a; return a; }
    return 0;
}
static DWORD WINAPI c_dog(void *p) { (void)p; Sleep(1500); g_ret = -98; g_exc = 0; g_err = SEED; ROW("(-98: the program still waits after 1.5 s) inside=%lld messages READ=%d WRITE=%d SEEK=%d CLOSE=%d", c_in, c_n[0], c_n[1], c_n[2], c_n[4]); NEXT_PROCESS(); return 0; }
static LONGLONG c_do(int op) { char b[16] = ""; return op == 0 ? mmioRead(g_h, b, 8) : op == 1 ? mmioWrite(g_h, b, 8) : op == 2 ? mmioSeek(g_h, 4, SEEK_SET) : mmioClose(g_h, 0); }
static int c_op; static LONGLONG c_r1;
static DWORD WINAPI c_worker(void *p) { (void)p; c_r1 = c_do(c_op); return 0; }
static void CALLBACK c_fib2(void *p) { (void)p; c_r1 = c_do(c_op); SwitchToFiber(c_main); }
static void grp_mmio2(int arg)
{
    static const char *const hn[] = { "mmioClose_inside", "mmioClose_in_another_fiber", "mmioClose_in_another_thread", "ExitThread", "TerminateThread", "fiber_left_in_the_procedure", "mmioClose_twice_inside" }, *const opn[] = { "mmioRead", "mmioWrite", "mmioSeek", "mmioClose" }; static const int msg[] = { MMIOM_READ, MMIOM_WRITE, MMIOM_SEEK, MMIOM_CLOSE }; int h, op; (void)arg;
    for (h = 0; h < 7; h++) for (op = 0; op < 4; op++) {
        MMIOINFO mi; LONGLONG r1 = -1, r2; HANDLE t = NULL; if (!CASE("%s.during_%s", hn[h], opn[op])) continue;
        memset(&mi, 0, sizeof mi); mi.pIOProc = cproc; c_at = -1; g_h = mmioOpenW(NULL, &mi, MMIO_READWRITE); if (!g_h) { SKIPROW("not_opened"); continue; }
        if (op == 2) c_do(0);       /* a seek that calls the procedure needs a position that differs */
        memset(c_n, 0, sizeof c_n); c_in = -77; c_r1 = -77; c_how = h; c_op = op; CloseHandle(CreateThread(NULL, 0, c_dog, NULL, 0, NULL)); c_main = ConvertThreadToFiber(NULL); c_other = CreateFiber(0, c_fiber, NULL); c_ev = CreateEventW(NULL, FALSE, FALSE, NULL); c_at = msg[op];
        if (h == 3 || h == 4) { t = CreateThread(NULL, 0, c_worker, NULL, 0, NULL); if (h == 4) { WaitForSingleObject(c_ev, 500); TerminateThread(t, 6); } WaitForSingleObject(t, 500); r1 = c_r1; }
        else if (h == 5) { void *f = CreateFiber(0, c_fib2, NULL); SwitchToFiber(f); c_in = mmioClose(g_h, 0); SwitchToFiber(f); r1 = c_r1; }
        else { CALL(c_do(op)); r1 = g_exc ? (LONGLONG)g_exc : g_ret; }
        CALL(mmioClose(g_h, 0)); r2 = g_ret; g_ret = r1; if (!g_exc) { g_err = SEED; ROW("(the first call) inside=%lld (-77: not reached, -99: waits) mmioClose_afterwards=%lld messages READ=%d WRITE=%d SEEK=%d CLOSE=%d", c_in, r2, c_n[0], c_n[1], c_n[2], c_n[4]); } else ROW("inside=%lld", c_in); NEXT_PROCESS();
    }
}

/* ==== jump ==== */
static DWORD j_at, j_how, j_closing; static jmp_buf j_jb; static HINTERNET j_req; static BOOL j_in; static char j_log[400];
static void CALLBACK j_cb(HINTERNET h, DWORD_PTR c, DWORD st, void *i, DWORD n)
{
    (void)c; (void)i; (void)n; (void)h; if (st == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) j_closing++; if (strlen(j_log) < 350) sprintf(j_log + strlen(j_log), " %lx", st);
    if (st == j_at) { j_at = 0; if (j_how == 2) { SetLastError(0); j_in = WinHttpCloseHandle(j_req) ? 1 : -(int)GetLastError(); return; } if (j_how) longjmp(j_jb, 1); RaiseException(0xE0000001, 0, 0, NULL); }
}
static DWORD WINAPI j_srv(void *p)
{
    SOCKET l = (SOCKET)(ULONG_PTR)p, s; char b[2000]; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) { if (recv(s, b, sizeof b, 0) > 0) send(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", 59, 0); shutdown(s, SD_SEND); Sleep(20); closesocket(s); } return 0;
}
static DWORD WINAPI j_dog(void *p) { Sleep(2500); g_ret = -98; g_exc = 0; g_err = SEED; ROW("(-98: still waits after 2.5 s) in=%s callbacks:%s", (const char *)*(void **)p, j_log); NEXT_PROCESS(); return 0; }
static void grp_jump(int arg)
{
    static const DWORD at[] = { WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER, WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, WINHTTP_CALLBACK_STATUS_REQUEST_SENT, WINHTTP_CALLBACK_STATUS_RECEIVING_RESPONSE, WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING }; static const char *const an[] = { "CONNECTING", "SENDING_REQUEST", "REQUEST_SENT", "RECEIVING_RESPONSE", "RESPONSE_RECEIVED", "HANDLE_CLOSING" }, *const hn[] = { "exception", "longjmp", "WinHttpCloseHandle_inside" };
    int w, i, k; (void)arg;
    for (w = 0; w < 3; w++) for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) {
        WSADATA wd; struct sockaddr_in a; int al = sizeof a; SOCKET l; HINTERNET s, c; BOOL jumped = FALSE; static const char *stage = "request"; DWORD x; char first[60]; BOOL b1, b2, b3; DWORD e1; HANDLE t;
        if (!CASE("%s.at_%s.WinHttpCloseHandle_%s", hn[w], an[i], k ? "in_another_thread" : "in_this_thread")) continue;
        if (k && (w == 2 || i == 5)) { SKIPROW(w == 2 ? "same_as_in_this_thread" : "the_jump_would_leave_the_other_thread"); continue; }
        WSAStartup(0x202, &wd); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 5); getsockname(l, (struct sockaddr *)&a, &al); CloseHandle(CreateThread(NULL, 0, j_srv, (void *)(ULONG_PTR)l, 0, NULL));
        s = WinHttpOpen(L"q", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0); c = WinHttpConnect(s, L"127.0.0.1", ntohs(a.sin_port), 0); j_req = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0); WinHttpSetStatusCallback(j_req, j_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        j_closing = 0; j_log[0] = 0; j_in = -7777; j_how = (DWORD)w; j_at = at[i]; CloseHandle(CreateThread(NULL, 0, j_dog, (void *)&stage, 0, NULL)); g_ret = 0; g_exc = 0; g_err = SEED;
        if (w == 1) { if (!setjmp(j_jb)) { CALL(WinHttpSendRequest(j_req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(j_req, NULL)); } else jumped = TRUE; } else CALL(WinHttpSendRequest(j_req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(j_req, NULL));
        if (jumped) strcpy(first, "jumped"); else if (g_exc) sprintf(first, "exception_%lx", g_exc); else sprintf(first, "%lld/%lu", g_ret, g_ret ? 0 : g_err);
        stage = "WinHttpCloseHandle(request)"; g_exc = 0; jumped = FALSE; x = 0;
        if (k) { static DWORD_PTR q; q = (DWORD_PTR)j_req; t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)WinHttpCloseHandle, j_req, 0, NULL); WaitForSingleObject(t, 2000); GetExitCodeThread(t, &x); g_ret = x; g_err = SEED; (void)q; }
        else if (i == 5 && w == 1) { if (!setjmp(j_jb)) CALL(WinHttpCloseHandle(j_req)); else { g_ret = -77; g_exc = 0; g_err = SEED; } } else CALL(WinHttpCloseHandle(j_req));
        { LONGLONG r = g_ret; DWORD e = g_err; x = g_exc; g_exc = 0; stage = "WinHttpCloseHandle_again"; SetLastError(0); b1 = WinHttpCloseHandle(j_req); e1 = b1 ? 0 : GetLastError(); stage = "WinHttpCloseHandle(connection)"; b2 = WinHttpCloseHandle(c); stage = "WinHttpCloseHandle(session)"; b3 = WinHttpCloseHandle(s); g_ret = r; g_err = e; g_exc = x; }
        ROW("(WinHttpCloseHandle of the request, -77: jumped out) first=%s inside=%d again=%d/%lu connection=%d session=%d HANDLE_CLOSING=%lu callbacks:%s", first, j_in, b1, e1, b2, b3, j_closing, j_log); NEXT_PROCESS();
    }
}

/* ==== com ==== */
typedef struct { IUnknown u; LONG ref; } Xo;
static HRESULT STDMETHODCALLTYPE xo_qi(IUnknown *t, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown)) { *o = t; IUnknown_AddRef(t); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE xo_add(IUnknown *t) { return (ULONG)InterlockedIncrement(&((Xo *)t)->ref); }
static ULONG STDMETHODCALLTYPE xo_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((Xo *)t)->ref); }
static IUnknownVtbl xo_vt = { xo_qi, xo_add, xo_rel }; static Xo xo = { { &xo_vt }, 1 };
static IStream *x_strm; static HANDLE x_ready;
static DWORD WINAPI x_sta(void *p) { MSG m; (void)p; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, &xo.u, &x_strm); SetEvent(x_ready); while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); return 0; }
static char x_got[300];
static LRESULT CALLBACK x_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if ((m >= WM_DDE_FIRST && m <= WM_DDE_LAST) || m == WM_USER + 1 || m == WM_TIMER) { if (strlen(x_got) < 250) sprintf(x_got + strlen(x_got), " %x", m); return 0; } return DefWindowProcW(h, m, w, l); }
static void grp_com(int arg)
{
    static const char *const wn[] = { "own_object", "proxy_in_this_process", "marshaler_of_the_standard" }; int i, k, n; (void)arg;
    for (i = 0; i < 3; i++) {
        IUnknown *u = &xo.u; HRESULT hc = 0; if (!CASE("CoAllowSetForegroundWindow.%s", wn[i])) continue;
        CoInitializeEx(NULL, COINIT_MULTITHREADED); if (i == 1) { x_ready = CreateEventW(NULL, FALSE, FALSE, NULL); CreateThread(NULL, 0, x_sta, NULL, 0, NULL); WaitForSingleObject(x_ready, 2000); u = NULL; hc = x_strm ? CoGetInterfaceAndReleaseStream(x_strm, &IID_IUnknown, (void **)&u) : E_FAIL; } if (i == 2) { u = NULL; hc = CoGetStandardMarshal(&IID_IUnknown, &xo.u, MSHCTX_LOCAL, NULL, 0, (IMarshal **)&u); }
        if (!u) { SKIPROW("no_object"); continue; }
        CALL(CoAllowSetForegroundWindow(u, NULL)); ROWST("made=%08lX", hc); NEXT_PROCESS();
    }
    for (k = 0; k < 2; k++) for (i = 0; i < 4; i++) {
        static const char *const rn[] = { "stream_to_empty", "storage_to_empty", "empty_exists_already", "commit_and_reopen" }; WCHAR p[MAX_PATH]; IStorage *g = NULL, *q = NULL; IStream *s = NULL; HRESULT c, o; if (!CASE("RenameElement.%s.%s", k ? "transacted" : "direct", rn[i])) continue;
        CoInitialize(NULL); path_in(p, L"rn.stg"); StgCreateDocfile(p, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | (k ? STGM_TRANSACTED : 0), 0, &g); if (!g) { SKIPROW("no_file"); continue; }
        if (i == 1) { IStorage_CreateStorage(g, L"old", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &q); if (q) IStorage_Release(q); } else { IStorage_CreateStream(g, L"old", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s); if (s) { s->lpVtbl->Write(s, "xy", 2, NULL); IStream_Release(s); } }
        if (i == 2) { s = NULL; IStorage_CreateStream(g, L"", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s); if (s) IStream_Release(s); }
        CALL(IStorage_RenameElement(g, L"old", L"")); c = IStorage_Commit(g, 0); if (i == 3) { IStorage_Release(g); g = NULL; StgOpenStorage(p, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &g); }
        s = NULL; q = NULL; o = !g ? E_FAIL : i == 1 ? IStorage_OpenStorage(g, L"", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &q) : IStorage_OpenStream(g, L"", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s); ROWST("Commit=%08lX open_of_the_empty_name=%08lX", c, o); NEXT_PROCESS();
    }
    for (i = 0; i < 5; i++) for (k = 0; k < 2; k++) {
        static const int dep[] = { 10, 100, 250, 1000, 4000 }; static IStorage *lv[4001]; IStorage *d = NULL, *x; IStream *s = NULL; int m = 0; HRESULT h = 0; if (!CASE("IStorage_CopyTo.%d_levels.%s", dep[i], k ? "transacted" : "direct")) continue;
        CoInitialize(NULL); StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &lv[0]); for (n = 0; n < dep[i] && lv[n]; n++) { h = IStorage_CreateStorage(lv[n], L"s", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &lv[n + 1]); if (h) break; } if (!h) IStorage_CreateStream(lv[n], L"end", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s); if (s) IStream_Release(s);
        for (; n > 0; n--) IStorage_Release(lv[n]);
        StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | (k ? STGM_TRANSACTED : 0), 0, &d); CALL(IStorage_CopyTo(lv[0], 0, NULL, NULL, d));
        if (!g_exc) { for (x = d; x && m < 4100; m++) { IStorage *y = NULL; if (IStorage_OpenStorage(x, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &y)) break; x = y; } }
        ROWST("made=%08lX levels_in_the_copy=%d", h, m); NEXT_PROCESS();
    }
    for (i = 0; i < 5; i++) for (k = 0; k < 3; k++) {
        static const DWORD fl[] = { 0, COWAIT_ALERTABLE, COWAIT_INPUTAVAILABLE, 8 /* COWAIT_DISPATCH_CALLS */, 0x10 /* COWAIT_DISPATCH_WINDOW_MESSAGES */ }; static const char *const fnm[] = { "flags_0", "ALERTABLE", "INPUTAVAILABLE", "DISPATCH_CALLS", "DISPATCH_WINDOW_MESSAGES" }, *const mnm[] = { "two_DDE_and_WM_QUIT", "two_DDE", "WM_QUIT_and_WM_USER" }; WNDCLASSW wc; HWND w; HANDLE e; DWORD ix = 99, t0, t1; MSG m; char left[200] = ""; BOOL quit = FALSE; HRESULT h;
        if (!CASE("CoWaitForMultipleHandles.%s.%s", fnm[i], mnm[k])) continue;
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); memset(&wc, 0, sizeof wc); wc.lpfnWndProc = x_wnd; wc.lpszClassName = L"q1440dde"; wc.hInstance = GetModuleHandleW(NULL); RegisterClassW(&wc); w = CreateWindowExW(0, L"q1440dde", L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL); e = CreateEventW(NULL, FALSE, FALSE, NULL); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        x_got[0] = 0; if (k < 2) { PostMessageW(w, WM_DDE_ACK, 0, 0); PostMessageW(w, WM_DDE_TERMINATE, 0, 0); } else PostMessageW(w, WM_USER + 1, 0, 0); if (k != 1) PostQuitMessage(44);
        t0 = GetTickCount(); CALL(CoWaitForMultipleHandles(fl[i], 300, 1, &e, &ix)); h = (HRESULT)g_ret; t1 = GetTickCount() - t0; (void)h;
        { char in[300]; strcpy(in, x_got); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_QUIT) { quit = TRUE; break; } if (strlen(left) < 150) sprintf(left + strlen(left), " %x", m.message); } ROWST("index=%lu %s handled_during_the_wait:%s left_in_the_queue:%s WM_QUIT_left=%d", ix, t1 < 150 ? "at_once" : "after_the_time_limit", in, left, quit); } NEXT_PROCESS();
    }
}

/* ==== rpc2: which state makes RpcMgmtSetServerStackSize fail ==== */
static void CALLBACK l_cb(DWORD a, DWORD b, DWORD_PTR c, DWORD_PTR d, DWORD_PTR e, DWORD_PTR f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static void grp_rpc2(int arg)
{
    static const char *const n[] = { "nothing", "RpcServerRegisterIf", "RpcServerListen", "RegisterIf_and_Listen", "UseProtseqW_ncalrpc", "UseProtseqW_ncacn_ip_tcp", "UseProtseqW_ncacn_np", "UseProtseqEpW_ncalrpc", "UseProtseqEpW_ncalrpc_bad_endpoint", "UseProtseqW_bad_protocol", "UseProtseqExW_ncalrpc", "UseAllProtseqs", "UseProtseqIfW_no_endpoint", "Listen_then_StopServerListening", "UseProtseq_RegisterIf_UnregisterIf", "RpcServerRegisterAuthInfoW", "RpcServerInqBindings", "RpcBindingFromStringBindingW_ncalrpc", "RpcServerInqDefaultPrincNameW", "RpcServerUseProtseqW_max_calls_0",
        "lineInitializeExW", "lineInitializeExW_and_lineShutdown", "phoneInitializeExW", "RasEnumConnectionsW", "RasEnumDevicesW", "RasEnumEntriesW", "BluetoothFindFirstRadio", "BthpFindPnpInfo_NULL", "load_tapi32", "load_rasapi32", "CoInitialize_MTA", "CoMarshalInterface_MTA", "CoMarshalInterThreadInterfaceInStream_STA", "CoRegisterClassObject_LOCAL_SERVER", "OpenSCManagerW", "SQLAllocHandle_ENV", "GetAddrInfoW", "WSAStartup", "SHGetKnownFolderPath" };
    static const GUID ifid = { 0x14401440, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } }, ndr = { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } };
    PF(LONG, (WINAPI *f))(ULONG) = GET(LoadLibraryW(L"rpcrt4.dll"), "RpcMgmtSetServerStackSize"); int i; (void)arg;
    for (i = 0; i < 39; i++) {
        RPC_SERVER_INTERFACE sif; LONG r = 0; LONG first; if (!CASE("RpcMgmtSetServerStackSize.after_%s", n[i])) continue;
        memset(&sif, 0, sizeof sif); sif.Length = sizeof sif; sif.InterfaceId.SyntaxGUID = ifid; sif.InterfaceId.SyntaxVersion.MajorVersion = 1; sif.TransferSyntax.SyntaxGUID = ndr; sif.TransferSyntax.SyntaxVersion.MajorVersion = 2;
#define LRPC (RPC_WSTR)L"ncalrpc"
        switch (i) {
        case 1: r = RpcServerRegisterIf(&sif, NULL, NULL); break; case 2: r = RpcServerListen(1, 4, TRUE); break; case 3: r = RpcServerRegisterIf(&sif, NULL, NULL); r = r * 10000 + RpcServerListen(1, 4, TRUE); break;
        case 4: r = RpcServerUseProtseqW(LRPC, 10, NULL); break; case 5: r = RpcServerUseProtseqW((RPC_WSTR)L"ncacn_ip_tcp", 10, NULL); break; case 6: r = RpcServerUseProtseqW((RPC_WSTR)L"ncacn_np", 10, NULL); break;
        case 7: { WCHAR e[40]; _snwprintf(e, 40, L"q1440ep%lx", GetTickCount()); r = RpcServerUseProtseqEpW(LRPC, 10, (RPC_WSTR)e, NULL); break; } case 8: r = RpcServerUseProtseqEpW(LRPC, 10, (RPC_WSTR)L"a\\b/c", NULL); break; case 9: r = RpcServerUseProtseqW((RPC_WSTR)L"no_such", 10, NULL); break;
        case 10: { RPC_POLICY p; memset(&p, 0, sizeof p); p.Length = sizeof p; r = RpcServerUseProtseqExW(LRPC, 10, NULL, &p); break; } case 11: r = RpcServerUseAllProtseqs(10, NULL); break; case 12: r = RpcServerUseProtseqIfW(LRPC, 10, &sif, NULL); break;
        case 13: r = RpcServerListen(1, 4, TRUE); r = r * 10000 + RpcMgmtStopServerListening(NULL); break; case 14: r = RpcServerUseProtseqW(LRPC, 10, NULL); RpcServerRegisterIf(&sif, NULL, NULL); RpcServerUnregisterIf(&sif, NULL, FALSE); break;
        case 15: r = RpcServerRegisterAuthInfoW(NULL, RPC_C_AUTHN_WINNT, NULL, NULL); break; case 16: { RPC_BINDING_VECTOR *v = NULL; r = RpcServerInqBindings(&v); break; } case 17: { RPC_BINDING_HANDLE b = NULL; r = RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:[q1440x]", &b); break; } case 18: { RPC_WSTR s = NULL; r = RpcServerInqDefaultPrincNameW(RPC_C_AUTHN_WINNT, &s); break; } case 19: r = RpcServerUseProtseqW(LRPC, 0, NULL); break;
        case 20: case 21: case 22: { PF(LONG, (WINAPI *li))(void *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, void *) = GET(LoadLibraryW(L"tapi32.dll"), i == 22 ? "phoneInitializeExW" : "lineInitializeExW"); PF(LONG, (WINAPI *ls))(DWORD) = GET(GetModuleHandleW(L"tapi32.dll"), "lineShutdown"); DWORD app = 0, dv = 0, ver = 0x00020000; LineParams lp; memset(&lp, 0, sizeof lp); lp.dwTotalSize = sizeof lp; lp.dwOptions = 2; r = li ? li(&app, GetModuleHandleW(NULL), NULL, L"q1440", &dv, &ver, &lp) : -1; if (i == 21 && !r) r = ls(app); (void)l_cb; break; }
        case 23: { PF(DWORD, (WINAPI *q))(void *, DWORD *, DWORD *) = GET(LoadLibraryW(L"rasapi32.dll"), "RasEnumConnectionsW"); static DWORD b[3000]; DWORD cb = sizeof b, c = 0; b[0] = sizeof(void *) == 8 ? 0x5D4 : 0x5CC; r = q ? (LONG)q(b, &cb, &c) : -1; break; }
        case 24: { PF(DWORD, (WINAPI *q))(void *, DWORD *, DWORD *) = GET(LoadLibraryW(L"rasapi32.dll"), "RasEnumDevicesW"); DWORD cb = 0, c = 0; r = q ? (LONG)q(NULL, &cb, &c) : -1; break; }
        case 25: { PF(DWORD, (WINAPI *q))(void *, void *, void *, DWORD *, DWORD *) = GET(LoadLibraryW(L"rasapi32.dll"), "RasEnumEntriesW"); DWORD cb = 0, c = 0; r = q ? (LONG)q(NULL, NULL, NULL, &cb, &c) : -1; break; }
        case 26: { PF(HANDLE, (WINAPI *q))(void *, HANDLE *) = GET(LoadLibraryW(L"bluetoothapis.dll"), "BluetoothFindFirstRadio"); DWORD p = 4; HANDLE h = NULL; r = q && q(&p, &h) ? 0 : (LONG)GetLastError(); break; } case 27: { PF(DWORD, (WINAPI *q))(void *, void *, void *, void *) = GET(LoadLibraryW(L"bluetoothapis.dll"), "BthpFindPnpInfo"); r = q ? (LONG)q(NULL, NULL, NULL, NULL) : -1; break; }
        case 28: r = LoadLibraryW(L"tapi32.dll") ? 0 : -1; break; case 29: r = LoadLibraryW(L"rasapi32.dll") ? 0 : -1; break; case 30: r = CoInitializeEx(NULL, COINIT_MULTITHREADED); break;
        case 31: { IStream *s = NULL; CoInitializeEx(NULL, COINIT_MULTITHREADED); CreateStreamOnHGlobal(NULL, TRUE, &s); r = CoMarshalInterface(s, &IID_IUnknown, &xo.u, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL); break; } case 32: { IStream *s = NULL; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); r = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, &xo.u, &s); break; } case 33: { DWORD c = 0; CoInitializeEx(NULL, COINIT_MULTITHREADED); r = CoRegisterClassObject(&ifid, &xo.u, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &c); break; }
        case 34: r = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT) ? 0 : (LONG)GetLastError(); break; case 35: { PF(short, (WINAPI *q))(short, void *, void **) = GET(LoadLibraryW(L"odbc32.dll"), "SQLAllocHandle"); void *h = NULL; r = q ? q(1, NULL, &h) : -1; break; } case 36: { WSADATA wd; ADDRINFOW *ai = NULL; WSAStartup(0x202, &wd); r = GetAddrInfoW(L"localhost", NULL, NULL, &ai); break; } case 37: { WSADATA wd; r = WSAStartup(0x202, &wd); break; } case 38: { PF(HRESULT, (WINAPI *q))(const GUID *, DWORD, HANDLE, PWSTR *) = GET(LoadLibraryW(L"shell32.dll"), "SHGetKnownFolderPath"); static const GUID de = { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } }; PWSTR s = NULL; r = q(&de, 0, NULL, &s); break; }
        }
        first = f(0x10000); CALL(f(0x40000)); g_err = SEED; ROW("(second call, 256 KB) the state's call=%ld first call, 64 KB=%ld", r, first); NEXT_PROCESS();
    }
}
#ifndef Q_NO_GROUPS     /* sweep183 takes parts of this file */
static const Group groups[] = {
#ifndef PART2
    { "regdel", grp_regdel, 0, 0, 40000 }, { "hkcr", grp_hkcr, 0, 0, 30000 }, { "zone", grp_zone, 0, 0, 30000 }, { "refused", grp_refused, 0, 0, 30000 },
#else
    { "runs", grp_runs, 0, 0, 30000 }, { "mmio2", grp_mmio2, 0, 0, 30000 }, { "acm", grp_acm, 0, 0, 20000 }, { "jump", grp_jump, 0, 0, 30000 }, { "rpc2", grp_rpc2, 0, 0, 30000 }, { "com", grp_com, 0, 0, 30000 },
#endif
};
int main(int argc, char **argv)
{
    (void)main164; (void)grp_regdel; (void)grp_hkcr; (void)grp_zone; (void)grp_refused; (void)grp_runs; (void)grp_mmio2; (void)grp_acm; (void)grp_jump; (void)grp_rpc2; (void)grp_com;
#ifndef PART2
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440p5");
#else
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440p5b");
#endif
}
#endif
