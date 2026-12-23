/*
 * probe-reg-tools.c - two open questions of batch REG-TOOLS (rows DL2-2 and RG-6 of scans/bugs.tsv).
 *   copy    SHCopyKeyW and RegCopyTreeW into a key below the source, and into the source itself
 *   query   reg.exe query with /k: with and without /f, /s, /c, /e, /v; the exact output (| is an end of line, \r left out)
 * Suite "q1440regtools" for tools/win_probe (branch win-probe/core-oracle): copy it there as sweepNNN_oracle.c.
 * Touches only HKEY_CURRENT_USER\Software\q1440rt. Frame and output: q1440.h.
 */
#include "q1440.h"
#include <shlwapi.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")
#define BASE_ L"Software\\q1440rt"
#define P_ BASE_ L"\\P"

static void put_v(const WCHAR *key, const WCHAR *name, const WCHAR *text)
{
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return;
    RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)text, (DWORD)(wcslen(text) + 1) * 2);
    RegCloseKey(k);
}
static void fresh(void) { RegDeleteTreeW(HKEY_CURRENT_USER, BASE_); RegDeleteKeyW(HKEY_CURRENT_USER, BASE_); }

static char g_text[8000];
static int g_len, g_keys, g_deepest;
/* name(values; subkeys) of the first four levels; all levels are counted */
static void tree(HKEY k, int depth)
{
    DWORD vals = 0, i, n; WCHAR name[260]; HKEY c;
    g_keys++; if (depth > g_deepest) g_deepest = depth;
    if (depth >= 520 || g_keys > 5000) return;
    RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &vals, NULL, NULL, NULL, NULL);
    if (depth < 4) g_len += sprintf(g_text + g_len, "%luv{", (unsigned long)vals);
    for (i = 0; n = 260, !RegEnumKeyExW(k, i, name, &n, NULL, NULL, NULL, NULL); i++) {
        if (depth < 4) g_len += sprintf(g_text + g_len, " %ls=", name);
        if (!RegOpenKeyExW(k, name, 0, KEY_READ, &c)) { tree(c, depth + 1); RegCloseKey(c); }
    }
    if (depth < 4) g_len += sprintf(g_text + g_len, "}");
}

static HKEY t_from, t_to; static const WCHAR *t_sub; static int t_fn;
static DWORD WINAPI copy_thread(void *p)     /* on a thread: an endless recursion ends it, not the frame */
{
    (void)p;
    if (t_fn) CALL(RegCopyTreeW(t_from, t_sub, t_to)); else CALL(SHCopyKeyW(t_from, t_sub, t_to, 0));
    return 0;
}
static void grp_copy(int arg)
{
    static const char *const fn[] = { "SHCopyKeyW", "RegCopyTreeW" }, *const src[] = { "source_by_handle", "source_by_name" },
        *const to[] = { "into_a_new_child", "into_a_grandchild", "into_the_source", "beside_the_source" };
    static const WCHAR *const dst[] = { P_ L"\\d", P_ L"\\z\\d", P_, BASE_ L"\\D" };
    int f, s, t; (void)arg;
    for (f = 0; f < 2; f++) for (s = 0; s < 2; s++) for (t = 0; t < 4; t++) {
        HKEY p = NULL, d = NULL, b = NULL; HANDLE h; DWORD w; LONGLONG ret; DWORD e, x;
        if (!CASE("%s.%s.%s", fn[f], src[s], to[t])) continue;
        fresh(); put_v(P_, L"v", L"p"); put_v(P_ L"\\a", L"v", L"a"); put_v(P_ L"\\z", L"v", L"z"); put_v(P_ L"\\z\\c", L"v", L"c");
        RegOpenKeyExW(HKEY_CURRENT_USER, P_, 0, KEY_ALL_ACCESS, &p);
        RegCreateKeyExW(HKEY_CURRENT_USER, dst[t], 0, NULL, 0, KEY_ALL_ACCESS, NULL, &d, NULL);
        if (!p || !d) { SKIPROW("no_key"); continue; }
        t_from = s ? HKEY_CURRENT_USER : p; t_sub = s ? P_ : NULL; t_to = d; t_fn = f;
        h = CreateThread(NULL, 0, copy_thread, NULL, 0, NULL); w = WaitForSingleObject(h, 9000); CloseHandle(h);
        ret = g_ret; e = g_err; x = g_exc;
        g_len = g_keys = g_deepest = 0; g_text[0] = 0;
        if (!RegOpenKeyExW(HKEY_CURRENT_USER, BASE_, 0, KEY_READ, &b)) { tree(b, 0); RegCloseKey(b); }
        g_ret = ret; g_err = e; g_exc = x;
        ROW("%safterwards %d keys, deepest %d: %s", w ? "DID NOT END in 9 s; " : "", g_keys, g_deepest, g_text);
        if (w) NEXT_PROCESS();
        RegCloseKey(p); RegCloseKey(d); fresh();
    }
}

static DWORD tool(const WCHAR *cmd, char *o, DWORD cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR dir[MAX_PATH], f[MAX_PATH + 30], c[600];
    DWORD x = 9999, n = 0, i, m = 0; HANDLE h;
    GetTempPathW(MAX_PATH, dir); _snwprintf(f, MAX_PATH + 30, L"%lsq1440rt.out", dir);
    h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h; wcscpy(c, cmd);
    if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, 5000)) { TerminateProcess(pi.hProcess, 9998); WaitForSingleObject(pi.hProcess, 3000); }
        GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, o, cap - 1, &n, NULL); CloseHandle(h); DeleteFileW(f);
    for (i = 0; i < n; i++) if (o[i] != '\r') o[m++] = o[i] == '\n' ? '|' : o[i] == '\t' ? '>' : o[i];
    o[m] = 0;
    return x;
}
static void grp_query(int arg)
{
    /* P: value apple=apple; subkeys Apple (value v=apple), bAPPLEb (subkey apple2), z (value apple=x) */
    static const struct { const char *row; const WCHAR *args; } c[] = {
        { "f_apple.k", L"/f apple /k" }, { "k.f_apple", L"/k /f apple" }, { "s.f_apple.k", L"/s /f apple /k" }, { "s.f_apple.k.c", L"/s /f apple /k /c" },
        { "s.f_apple.k.e", L"/s /f apple /k /e" }, { "s.f_apple.k.c.e", L"/s /f apple /k /c /e" }, { "s.f_star.k", L"/s /f * /k" }, { "s.f_a_star.k", L"/s /f a*2 /k" },
        { "f_none.k", L"/f none /k" }, { "s.f_none.k", L"/s /f none /k" }, { "s.f_P.k", L"/s /f P /k" }, { "s.f_empty.k", L"/s /f \"\" /k" },
        { "k", L"/k" }, { "s.k", L"/s /k" }, { "k.k.f_apple", L"/k /k /f apple" }, { "k.v_apple", L"/k /v apple" }, { "k.f_apple.v", L"/k /f apple /v" },
        { "k.f_apple.v_apple", L"/k /f apple /v apple" }, { "k.f_apple.ve", L"/k /f apple /ve" }, { "s.f_apple.k.d", L"/s /f apple /k /d" }, { "s.f_apple.k.t_REG_SZ", L"/s /f apple /k /t REG_SZ" },
        { "s.f_apple.k.z", L"/s /f apple /k /z" }, { "s.f_apple", L"/s /f apple" }, { "s.f_apple.d", L"/s /f apple /d" }, { "s.v_apple", L"/s /v apple" }, { "s.v_none", L"/s /v none" }, { "f", L"/f" } };
    static char o[5000]; int i; (void)arg;
    fresh(); put_v(P_, L"apple", L"apple"); put_v(P_ L"\\Apple", L"v", L"apple"); put_v(P_ L"\\bAPPLEb\\apple2", L"v", L"x"); put_v(P_ L"\\z", L"apple", L"x");
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        WCHAR q[600];
        if (!CASE("reg_query.%s", c[i].row)) continue;
        _snwprintf(q, 600, L"reg.exe query HKCU\\" P_ L" %ls", c[i].args);
        CALL(tool(q, o, sizeof o)); ROW("(exit code) output=[%s]", o);
    }
    fresh();
}


/* REGX-3: the exact bytes of reg query /s with a refused subkey (n = line feed, r = carriage return), REGX-5: SHCopyKeyW with a link back */
#include <aclapi.h>
static LONG mklink(const WCHAR *key, const WCHAR *target)     /* target: below HKEY_CURRENT_USER */
{
    PF(NTS, (WINAPI *qo))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryObject"); BYTE b[1200]; UStr *u = (UStr *)b; WCHAR p[900]; HKEY k; LONG e; ULONG n;
    RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); qo(k, 1, b, sizeof b, &n); RegCloseKey(k);
    _snwprintf(p, 900, L"%.*ls%ls", (int)(u->Length / 2), u->Buffer, target + 8);     /* target starts with Software */
    e = RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, REG_OPTION_CREATE_LINK, KEY_ALL_ACCESS | KEY_CREATE_LINK, NULL, &k, NULL); if (e) return e;
    e = RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)p, (DWORD)wcslen(p) * 2); RegCloseKey(k); return e;
}
static void rmlink(const WCHAR *key) { HKEY k; PF(NTS, (WINAPI *del))(HANDLE) = GET(g_nt, "NtDeleteKey"); if (!RegOpenKeyExW(HKEY_CURRENT_USER, key, REG_OPTION_OPEN_LINK, KEY_ALL_ACCESS, &k)) { del(k); RegCloseKey(k); } }
static LONG access_to(const WCHAR *key, int refuse)
{
    static SID world = { 1, 1, { SECURITY_WORLD_SID_AUTHORITY }, { 0 } }; EXPLICIT_ACCESSW a; ACL *acl = NULL; HKEY k; LONG e;
    memset(&a, 0, sizeof a); a.grfAccessPermissions = refuse ? KEY_READ & ~READ_CONTROL : KEY_ALL_ACCESS; a.grfAccessMode = refuse ? DENY_ACCESS : GRANT_ACCESS; a.Trustee.TrusteeForm = TRUSTEE_IS_SID; a.Trustee.ptstrName = (WCHAR *)&world;
    SetEntriesInAclW(1, &a, NULL, &acl);
    e = RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k); if (e) return e;
    e = (LONG)SetSecurityInfo(k, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL); RegCloseKey(k); LocalFree(acl); return e;
}
static int raw_tool(const WCHAR *cmd, int errs, char *o, int cap)       /* the bytes: rn shown as \r \n */
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR f[MAX_PATH], c[600]; static char b[3000]; DWORD x = 9999, n = 0, i; int m = 0; HANDLE h, h2;
    h = CreateFileW(path_in(f, L"raw.out"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); h2 = CreateFileW(path_in(f, L"raw.err"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = h; si.hStdError = h2; wcscpy(c, cmd);
    if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { if (WaitForSingleObject(pi.hProcess, 6000)) { TerminateProcess(pi.hProcess, 9998); WaitForSingleObject(pi.hProcess, 3000); } GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    { HANDLE r = errs ? h2 : h; SetFilePointer(r, 0, NULL, FILE_BEGIN); ReadFile(r, b, sizeof b, &n, NULL); } CloseHandle(h); CloseHandle(h2);
    for (i = 0; i < n && m < cap - 3; i++) { if (b[i] == '\r') { o[m++] = '\\'; o[m++] = 'r'; } else if (b[i] == '\n') { o[m++] = '\\'; o[m++] = 'n'; } else o[m++] = b[i] == '\t' ? '>' : b[i]; }
    o[m] = 0; return (int)x;
}
static void grp_refused(int arg)
{
    static const char *const what[] = { "nothing_special", "refused", "refused_with_a_subkey", "dangling_link", "link_in_a_circle", "link_to_itself", "refused_is_the_last", "refused_is_the_only_one", "the_key_itself_refused", "two_refused_beside_each_other" };
    static const char *const args[] = { "/s", "", "/s /f v" }; static char o[6500]; int w, a, k; (void)arg;
    for (w = 0; w < 10; w++) for (a = 0; a < 3; a++) for (k = 0; k < 2; k++) {
        LONG e = 0, e2 = 0; WCHAR q[600];
        if (!CASE("reg_query_%s.%s.%s", args[a], what[w], k ? "stderr" : "stdout")) continue;
        fresh(); put_v(P_, L"v", L"p"); if (w != 6 && w != 7) put_v(P_ L"\\z", L"v", L"z"); if (w != 7) put_v(P_ L"\\a", L"v", L"a");
        if (w == 1 || w == 2 || w == 6 || w == 7 || w == 9) { put_v(P_ L"\\m", L"v", L"m"); if (w == 2) put_v(P_ L"\\m\\sub", L"v", L"s"); e = access_to(P_ L"\\m", 1); }
        if (w == 9) { put_v(P_ L"\\n", L"v", L"n"); e2 = access_to(P_ L"\\n", 1); } if (w == 8) e = access_to(P_, 1);
        if (w == 3) e = mklink(P_ L"\\m", P_ L"\\nothing"); if (w == 4) e = mklink(P_ L"\\m", P_); if (w == 5) e = mklink(P_ L"\\m", P_ L"\\m");
        _snwprintf(q, 600, L"reg.exe query HKCU\\" P_ L" %hs", args[a]); CALL(raw_tool(q, k, o, 5500)); g_err = SEED;
        ROW("(exit code) setup=%ld,%ld [%.4500s]", e, e2, o);
        if (w == 8) access_to(P_, 0); if (w == 1 || w == 2 || w == 6 || w == 7 || w == 9) access_to(P_ L"\\m", 0); if (w == 9) access_to(P_ L"\\n", 0); if (w >= 3 && w <= 5) rmlink(P_ L"\\m"); fresh();
    }
}
static void grp_linkback(int arg)
{
    static const char *const fn[] = { "SHCopyKeyW", "RegCopyTreeW" }, *const to[] = { "link_to_the_tree", "dangling_link", "link_beside" }; int f, t; (void)arg;
    for (f = 0; f < 2; f++) for (t = 0; t < 3; t++) {
        HKEY p = NULL, d = NULL, b = NULL; HANDLE h; DWORD w, x; LONG e; LONGLONG ret;
        if (!CASE("%s.%s", fn[f], to[t])) continue;
        fresh(); put_v(P_, L"v", L"p"); put_v(P_ L"\\a", L"v", L"a"); put_v(P_ L"\\z", L"v", L"z"); put_v(BASE_ L"\\other\\o", L"v", L"o");
        e = mklink(P_ L"\\m", t == 0 ? P_ : t == 1 ? P_ L"\\nothing" : BASE_ L"\\other");
        RegOpenKeyExW(HKEY_CURRENT_USER, P_, 0, KEY_ALL_ACCESS, &p); RegCreateKeyExW(HKEY_CURRENT_USER, BASE_ L"\\D", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &d, NULL);
        t_from = p; t_sub = NULL; t_to = d; t_fn = f; h = CreateThread(NULL, 0, copy_thread, NULL, 0, NULL); w = WaitForSingleObject(h, 9000); CloseHandle(h); ret = g_ret; x = g_err;
        rmlink(P_ L"\\m"); g_len = g_keys = g_deepest = 0; g_text[0] = 0; if (!RegOpenKeyExW(HKEY_CURRENT_USER, BASE_ L"\\D", 0, KEY_READ, &b)) { tree(b, 0); RegCloseKey(b); }
        g_ret = ret; g_err = x; ROW("%ssetup=%ld copy: %d keys, deepest %d: %s", w ? "DID NOT END in 9 s; " : "", e, g_keys, g_deepest, g_text);
        if (w) NEXT_PROCESS(); RegCloseKey(p); RegCloseKey(d); fresh();
    }
}
static const Group groups_rt[] = { { "copy", grp_copy, 0, 0, 30000 }, { "query", grp_query, 0, 0, 20000 }, { "refused", grp_refused, 0, 0, 25000 }, { "linkback", grp_linkback, 0, 0, 20000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups_rt, sizeof groups_rt / sizeof *groups_rt, "q1440regtools"); }
